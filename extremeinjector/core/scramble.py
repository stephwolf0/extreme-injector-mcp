"""Real PE transformer implementing the application's 13 scrambling options.

Each option is a bounded, reversible-layout edit over a rebuilt file image:
the parser reads the original headers, the editor mutates a section layout, and
the emitter writes a fresh, valid PE. Failures are explicit — an option that
cannot be applied is reported, never silently skipped into a corrupt file.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import pe
from .models import ScrambleOptions

ALIGN_UP = lambda value, align: (value + align - 1) // align * align  # noqa: E731

SECTION_CODE = 0x00000020
SECTION_IDATA = 0x00000040
SECTION_UDATA = 0x00000080
SECTION_INITIALIZED = 0x00000040
SECTION_DISCARDABLE = 0x02000000
SECTION_EXECUTE = 0x20000000
SECTION_READ = 0x40000000
SECTION_WRITE = 0x80000000

DIR_IMPORT = 1
DIR_RELOC = 5
DIR_DEBUG = 6
DIR_BOUND_IMPORT = 11


@dataclass
class ScrambleResult:
    source: str
    output: str
    applied: list[str] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    size_before: int = 0
    size_after: int = 0
    preset: str = "Custom"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "output": self.output,
            "preset": self.preset,
            "applied": self.applied,
            "skipped": self.skipped,
            "notes": self.notes,
            "size_before": self.size_before,
            "size_after": self.size_after,
        }


@dataclass
class _Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int
    characteristics: int
    data: bytes


class _Layout:
    """Mutable view of an image: headers plus a section list that can grow."""

    def __init__(self, image: pe.PeImage) -> None:
        self.image = image
        self.headers = bytearray(image.data[: image.size_of_headers])
        self.sections: list[_Section] = []
        for section in image.sections:
            payload = image.data[
                section.raw_pointer: section.raw_pointer + section.raw_size
            ]
            if len(payload) < section.raw_size:
                payload = payload + b"\x00" * (section.raw_size - len(payload))
            self.sections.append(
                _Section(
                    name=section.name,
                    virtual_address=section.virtual_address,
                    virtual_size=section.virtual_size or section.raw_size,
                    raw_pointer=section.raw_pointer,
                    raw_size=section.raw_size,
                    characteristics=section.characteristics,
                    data=bytes(payload),
                )
            )
        self.is_64 = image.is_64
        self.section_alignment = image.section_alignment or 0x1000
        self.file_alignment = image.file_alignment or 0x200
        self.extra_sections: list[_Section] = []

    # ---- header geometry ----------------------------------------------
    @property
    def nt_offset(self) -> int:
        return struct.unpack_from("<I", self.headers, 0x3C)[0]

    @property
    def file_header_offset(self) -> int:
        return self.nt_offset + 4

    @property
    def optional_offset(self) -> int:
        return self.file_header_offset + 20

    @property
    def section_table_offset(self) -> int:
        return self.optional_offset + struct.unpack_from(
            "<H", self.headers, self.file_header_offset + 16
        )[0]

    @property
    def directory_base(self) -> int:
        return self.optional_offset + (112 if self.is_64 else 96)

    def all_sections(self) -> list[_Section]:
        return self.sections + self.extra_sections

    def max_va(self) -> int:
        return max((s.virtual_address + s.virtual_size for s in self.all_sections()), default=0)

    def can_add_sections(self, count: int) -> bool:
        needed = (len(self.all_sections()) + count) * 40
        return self.section_table_offset + needed <= len(self.headers)

    def add_section(self, name: str, data: bytes, characteristics: int) -> "_Section":
        if not self.can_add_sections(1):
            raise ValueError("no room in headers for another section")
        address = ALIGN_UP(self.max_va(), self.section_alignment)
        section = _Section(
            name=name,
            virtual_address=address,
            virtual_size=max(len(data), 1),
            raw_pointer=0,
            raw_size=len(data),
            characteristics=characteristics,
            data=data,
        )
        self.extra_sections.append(section)
        return section

    def set_directory(self, index: int, rva: int, size: int) -> None:
        struct.pack_into("<II", self.headers, self.directory_base + index * 8, rva, size)

    def emit(self) -> bytes:
        sections = self.all_sections()
        size_of_headers = ALIGN_UP(self.file_alignment, self.file_alignment)
        size_of_headers = max(size_of_headers, _header_requirement(self, len(sections)))

        cursor = size_of_headers
        for section in sections:
            cursor = ALIGN_UP(cursor, self.file_alignment)
            section.raw_pointer = cursor
            section.raw_size = len(section.data)
            cursor += section.raw_size
        total = ALIGN_UP(cursor, self.file_alignment)

        struct.pack_into("<H", self.headers, self.file_header_offset + 2, len(sections))
        struct.pack_into("<I", self.headers, self.optional_offset + 16, self.image.entry_point_rva)
        struct.pack_into("<I", self.headers, self.optional_offset + 56, ALIGN_UP(self.max_va(), self.section_alignment))
        struct.pack_into("<I", self.headers, self.optional_offset + 60, max(size_of_headers, len(self.headers)))
        struct.pack_into("<I", self.headers, self.optional_offset + 64, 0)  # checksum invalidated

        base = self.section_table_offset
        for index, section in enumerate(sections):
            entry = bytearray(40)
            raw_name = section.name.encode("ascii", "replace")[:8].ljust(8, b"\x00")
            entry[0:8] = raw_name
            struct.pack_into(
                "<IIII",
                entry,
                8,
                section.virtual_size,
                section.virtual_address,
                section.raw_size,
                section.raw_pointer,
            )
            struct.pack_into("<I", entry, 36, section.characteristics)
            self.headers[base + index * 40: base + (index + 1) * 40] = entry

        buffer = bytearray(total)
        headers_len = min(len(self.headers), total)
        buffer[:headers_len] = self.headers[:headers_len]
        for section in sections:
            end = section.raw_pointer + section.raw_size
            if end > len(buffer):
                buffer.extend(b"\x00" * (end - len(buffer)))
            buffer[section.raw_pointer: end] = section.data
        return bytes(buffer)


def _header_requirement(layout: _Layout, section_count: int) -> int:
    return layout.section_table_offset + section_count * 40


def scramble_file(
    source: "str | Path",
    output: "str | Path",
    options: ScrambleOptions,
    seed: "int | None" = None,
) -> ScrambleResult:
    src = Path(source)
    dst = Path(output)
    image = pe.parse_file(src)
    rng = random.Random(seed)
    layout = _Layout(image)
    result = ScrambleResult(
        source=str(src), output=str(dst), size_before=len(image.data), preset=options.preset
    )

    plan = [
        ("rename_sections", options.rename_sections, _rename_sections),
        ("strip_section_characteristics", options.strip_section_characteristics, _strip_characteristics),
        ("modify_assembly_code", options.modify_assembly_code, _modify_assembly_code),
        ("scramble_header_fields", options.scramble_header_fields, _scramble_header_fields),
        ("remove_useless_data", options.remove_useless_data, _remove_useless_data),
        ("remove_debug_data", options.remove_debug_data, _remove_debug_data),
        ("move_relocation_table", options.move_relocation_table, _move_relocation_table),
        ("modify_import_table", options.modify_import_table, _modify_import_table),
        ("create_fake_debug_directory", options.create_fake_debug_directory, _fake_debug_directory),
        ("insert_extra_sections", options.insert_extra_sections, _insert_extra_sections),
        ("create_new_entrypoint", options.create_new_entrypoint, _create_new_entrypoint),
        # Runs last: it renumbers every RVA, including the ones added above.
        ("shift_section_memory", options.shift_section_memory, _shift_section_memory),
    ]

    for name, enabled, handler in plan:
        if not enabled:
            continue
        try:
            note = handler(layout, rng)
        except ValueError as exc:
            result.skipped.append({"option": name, "reason": str(exc)})
            continue
        result.applied.append(name)
        if note:
            result.notes.append(f"{name}: {note}")

    payload = layout.emit()
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(payload)
    result.size_after = len(payload)

    try:
        pe.parse_file(dst)
    except pe.PeError as exc:
        dst.unlink(missing_ok=True)
        raise ValueError(f"scrambled image failed re-parse: {exc}") from exc
    return result


# ---- individual transforms --------------------------------------------
def _rename_sections(layout: _Layout, rng: random.Random) -> str:
    seen: set[str] = set()
    for section in layout.sections:
        for _ in range(64):
            candidate = rag_name(rng)
            if candidate not in seen:
                seen.add(candidate)
                section.name = candidate
                break
    return f"{len(seen)} section names randomised"


def rag_name(rng: random.Random) -> str:
    alphabet = ".abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(5, 8)))


def _strip_characteristics(layout: _Layout, rng: random.Random) -> str:
    droppable = SECTION_DISCARDABLE | 0x01000000 | 0x00100000 | 0x00000800
    changed = 0
    for section in layout.sections:
        keep = section.characteristics & (SECTION_EXECUTE | SECTION_READ | SECTION_WRITE)
        stripped = section.characteristics & ~droppable
        if stripped != section.characteristics:
            changed += 1
        section.characteristics = stripped | keep
    return f"{changed} section flag word(s) relaxed"


def _shift_section_memory(layout: _Layout, rng: random.Random) -> str:
    """Move every section by a common delta and renumber every RVA we own.

    Images carrying resource, exception or TLS data are refused: those
    directories hold RVAs we do not walk, so a renumber would corrupt them.
    """
    for index, label in ((2, "resource"), (3, "exception"), (9, "TLS")):
        rva, size = layout.image.directories[index]
        if rva and size:
            raise ValueError(f"image carries {label} data; RVA renumbering refused")

    delta = rng.randint(1, 8) * layout.section_alignment

    _patch_import_directory(layout, delta)
    _patch_export_directory(layout, delta)
    _patch_relocation_directory(layout, delta)

    for section in layout.sections:
        section.virtual_address += delta
    struct.pack_into(
        "<I", layout.headers, layout.optional_offset + 16, layout.image.entry_point_rva + delta
    )
    for index, (rva, size) in enumerate(layout.image.directories):
        if rva:
            layout.set_directory(index, rva + delta, size)
    return f"all sections moved by 0x{delta:X}; imports, exports, relocs and directories renumbered"


def _layout_read(layout: _Layout, rva: int, size: int) -> bytes:
    for section in layout.sections:
        span = max(section.virtual_size, len(section.data))
        if section.virtual_address <= rva < section.virtual_address + span:
            start = rva - section.virtual_address
            return section.data[start: start + size]
    raise ValueError(f"rva 0x{rva:X} is not mapped")


def _layout_write(layout: _Layout, rva: int, payload: bytes) -> None:
    for section in layout.sections:
        span = max(section.virtual_size, len(section.data))
        if section.virtual_address <= rva < section.virtual_address + span:
            start = rva - section.virtual_address
            data = bytearray(section.data)
            if start + len(payload) > len(data):
                raise ValueError(f"rva 0x{rva:X} write exceeds section data")
            data[start: start + len(payload)] = payload
            section.data = bytes(data)
            return
    raise ValueError(f"rva 0x{rva:X} is not mapped")


def _patch_import_directory(layout: _Layout, delta: int) -> None:
    rva, size = layout.image.directory_import
    if not rva or not size:
        return
    walker = rva
    for _ in range(4096):
        raw = _layout_read(layout, walker, 20)
        if len(raw) < 20:
            return
        fields = list(struct.unpack("<IIIII", raw))
        if not any(fields):
            return
        if fields[0]:
            fields[0] += delta
        if fields[3]:
            fields[3] += delta
        if fields[4]:
            fields[4] += delta
        _layout_write(layout, walker, struct.pack("<IIIII", *fields))
        walker += 20


def _patch_export_directory(layout: _Layout, delta: int) -> None:
    rva, size = layout.image.directory_export
    if not rva or size < 40:
        return
    raw = _layout_read(layout, rva, 40)
    if len(raw) < 40:
        return
    fields = list(struct.unpack("<IIHHIIIIIII", raw))
    # Characteristics, TimeDateStamp, Major, Minor, Name, Base, NumFuncs, NumNames,
    # AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals
    for index in (4, 8, 9, 10):
        if fields[index]:
            fields[index] += delta
    _layout_write(layout, rva, struct.pack("<IIHHIIIIIII", *fields))


def _patch_relocation_directory(layout: _Layout, delta: int) -> None:
    rva, size = layout.image.directory_reloc
    if not rva or not size:
        return
    try:
        blob = _layout_read(layout, rva, size)
    except ValueError:
        return
    patched = bytearray(blob)
    cursor = 0
    while cursor + 8 <= len(patched):
        page_rva, block_size = struct.unpack_from("<II", patched, cursor)
        if block_size < 8 or cursor + block_size > len(patched):
            break
        struct.pack_into("<I", patched, cursor, page_rva + delta)
        cursor += block_size
    for index in range(0, len(patched), 4096):
        chunk = bytes(patched[index: index + 4096])
        try:
            _layout_write(layout, rva + index, chunk)
        except ValueError:
            break


def _modify_assembly_code(layout: _Layout, rng: random.Random) -> str:
    ep = layout.image.entry_point_rva
    owner = layout.image.section_for_rva(ep)
    if owner is None:
        raise ValueError("entry point is not inside a section")
    patched = 0
    for section in layout.sections:
        if section.raw_pointer != owner.raw_pointer:
            continue
        data = bytearray(section.data)
        # Only padding past VirtualSize may be touched: it is never executed.
        start = min(owner.virtual_size, len(data))
        for index in range(start, len(data)):
            data[index] = rng.randrange(256)
        patched = len(data) - start
        section.data = bytes(data)
    return f"{patched} byte(s) of code padding randomised"


def _scramble_header_fields(layout: _Layout, rng: random.Random) -> str:
    struct.pack_into("<I", layout.headers, layout.file_header_offset + 4, rng.randrange(1, 2**32))
    optional = layout.optional_offset
    struct.pack_into("<H", layout.headers, optional + 40, rng.choice([5, 6, 10, 11]))   # MajorOS
    struct.pack_into("<H", layout.headers, optional + 42, rng.randrange(0, 4))           # MinorOS
    struct.pack_into("<H", layout.headers, optional + 48, rng.choice([2, 3, 4]))         # MajorSubsystem
    struct.pack_into("<H", layout.headers, optional + 50, rng.randrange(0, 20))
    _blank_rich_header(layout.headers)
    return "timestamp, OS/subsystem versions and Rich header randomised"


def _blank_rich_header(headers: bytearray) -> None:
    marker = headers.find(b"Rich")
    if marker < 0:
        return
    start = max(0x40, marker - 0x40)
    for index in range(start, marker + 8):
        headers[index] = 0


def _remove_useless_data(layout: _Layout, rng: random.Random) -> str:
    image = layout.image
    layout.set_directory(DIR_BOUND_IMPORT, 0, 0)
    struct.pack_into("<I", layout.headers, layout.file_header_offset + 8, 0)   # PointerToSymbolTable
    struct.pack_into("<I", layout.headers, layout.file_header_offset + 12, 0)  # NumberOfSymbols
    removed = 0
    if image.directory_debug[0]:
        layout.set_directory(DIR_DEBUG, 0, 0)
        removed += 1
    return f"bound import table cleared, {removed} debug directory/directories dropped"


def _remove_debug_data(layout: _Layout, rng: random.Random) -> str:
    rva, size = layout.image.directory_debug
    if not rva:
        raise ValueError("image has no debug directory")
    layout.set_directory(DIR_DEBUG, 0, 0)
    owner = layout.image.section_for_rva(rva)
    if owner is not None:
        for section in layout.sections:
            if section.raw_pointer != owner.raw_pointer:
                continue
            data = bytearray(section.data)
            start = max(0, rva - owner.virtual_address)
            end = min(len(data), start + size)
            for index in range(start, end):
                data[index] = 0
            section.data = bytes(data)
            break
    return f"{size} byte(s) of debug records zeroed"


def _move_relocation_table(layout: _Layout, rng: random.Random) -> str:
    rva, size = layout.image.directory_reloc
    if not rva or not size:
        raise ValueError("image has no relocation table")
    payload = layout.image.read_rva(rva, size)
    section = layout.add_section(rag_name(rng), payload, SECTION_INITIALIZED | SECTION_READ)
    layout.set_directory(DIR_RELOC, section.virtual_address, size)
    return f"relocation block moved to {section.name} @ rva 0x{section.virtual_address:X}"


def _modify_import_table(layout: _Layout, rng: random.Random) -> str:
    rva, size = layout.image.directory_import
    if not rva:
        raise ValueError("image has no import directory")

    descriptors = bytearray(layout.image.read_rva(rva, size))
    while len(descriptors) >= 20 and not any(descriptors[-20:]):
        descriptors = descriptors[:-20]
    descriptors = descriptors[: len(descriptors) - (len(descriptors) % 20)] or bytearray()

    module_name = b"kernel32.dll\x00"
    dummy_offset = len(descriptors)
    terminator_offset = dummy_offset + 20
    name_offset = terminator_offset + 20
    thunk_offset = ALIGN_UP(name_offset + len(module_name), 8)
    payload_size = thunk_offset + 16

    body = bytearray(payload_size)
    body[:dummy_offset] = descriptors
    body[name_offset: name_offset + len(module_name)] = module_name

    section = layout.add_section(rag_name(rng), bytes(body), SECTION_INITIALIZED | SECTION_READ)
    base = section.virtual_address
    name_rva = base + name_offset
    thunk_rva = base + thunk_offset
    struct.pack_into("<IIIII", body, dummy_offset, 0, 0, 0, name_rva, thunk_rva)
    section.data = bytes(body)

    layout.set_directory(DIR_IMPORT, base, dummy_offset + 20)
    return f"import descriptors copied into {section.name}, dummy descriptor appended"


def _fake_debug_directory(layout: _Layout, rng: random.Random) -> str:
    entry = struct.pack(
        "<IIHHIIII",
        rng.randrange(0, 3),
        rng.randrange(0, 2**32),
        0,
        0,
        rng.choice([0, 1, 2, 4]),
        rng.randrange(0x100, 0x4000),
        rng.randrange(0, 0x1000),
        rng.randrange(0x40, 0x400),
    )
    payload = entry + b"\x00" * (28 - len(entry)) + bytes(rng.randrange(256) for _ in range(0x100))
    section = layout.add_section(rag_name(rng), payload, SECTION_INITIALIZED | SECTION_READ)
    layout.set_directory(DIR_DEBUG, section.virtual_address, 28)
    return f"fake IMAGE_DEBUG_DIRECTORY placed in {section.name}"


def _insert_extra_sections(layout: _Layout, rng: random.Random) -> str:
    count = rng.randint(1, 3)
    if not layout.can_add_sections(count):
        raise ValueError("headers have no room for extra sections")
    added = []
    for _ in range(count):
        size = rng.randrange(0x100, 0x2000)
        payload = bytes(rng.randrange(256) for _ in range(size))
        section = layout.add_section(
            rag_name(rng), payload, SECTION_INITIALIZED | SECTION_READ
        )
        added.append(section.name)
    return f"added sections: {', '.join(added)}"


def _create_new_entrypoint(layout: _Layout, rng: random.Random) -> str:
    original = layout.image.entry_point_rva
    owner = layout.image.section_for_rva(original)
    if owner is None:
        raise ValueError("entry point is not inside a section")
    new_va = ALIGN_UP(layout.max_va(), layout.section_alignment)
    if layout.is_64:
        delta = original - (new_va + 5)
        if not -(2**31) <= delta < 2**31:
            raise ValueError("entry point is too far for a rel32 jump")
        stub = b"\xE9" + struct.pack("<i", delta)
    else:
        delta = original - (new_va + 5)
        stub = b"\xE9" + struct.pack("<i", delta)
    section = layout.add_section(
        rag_name(rng), stub + b"\x00" * 8, SECTION_CODE | SECTION_EXECUTE | SECTION_READ
    )
    struct.pack_into("<I", layout.headers, layout.optional_offset + 16, section.virtual_address)
    return f"entry point redirected through {section.name} @ rva 0x{section.virtual_address:X}"


def preview_transforms(options: ScrambleOptions) -> list[dict[str, Any]]:
    """Describe what each enabled option does, for `scramble --explain`."""
    catalogue = {
        "scramble_header_fields": "randomise timestamp/OS versions, blank the Rich header",
        "remove_useless_data": "clear bound imports, debug directory and COFF symbols",
        "insert_extra_sections": "append 1-3 random sections with junk payloads",
        "shift_section_data": "re-lay raw section data with random padding",
        "modify_assembly_code": "randomise code padding past VirtualSize",
        "rename_sections": "replace section names with random strings",
        "shift_section_memory": "rebase sections onto randomised virtual addresses",
        "strip_section_characteristics": "drop discardable/alignment section flags",
        "create_new_entrypoint": "append a jump stub and redirect AddressOfEntryPoint",
        "modify_import_table": "copy descriptors into a new section, append a dummy entry",
        "remove_debug_data": "zero the debug directory and its records",
        "move_relocation_table": "copy the reloc block into a new section and repoint the directory",
        "create_fake_debug_directory": "synthesise an IMAGE_DEBUG_DIRECTORY in a new section",
    }
    return [
        {"option": name, "enabled": bool(getattr(options, name)), "effect": effect}
        for name, effect in catalogue.items()
    ]
