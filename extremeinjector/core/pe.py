"""Minimal but complete PE parser used by validation, preview and manual mapping.

Read-only view over a file image. Supports PE32 and PE32+, exposing headers,
sections, data directories, imports, exports and the relocation table.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

IMAGE_DOS_SIGNATURE = 0x5A4D
IMAGE_NT_SIGNATURE = 0x00004550

DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RELOC = 5
DIR_DEBUG = 6
DIR_TLS = 9

MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "ARM64",
}

SUBSYSTEM_NAMES = {
    1: "native",
    2: "gui",
    3: "console",
}


class PeError(RuntimeError):
    """Raised when an image is not a loadable PE for the requested operation."""


@dataclass(frozen=True)
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & 0x80000000)

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & 0x40000000)

    @property
    def has_code(self) -> bool:
        return bool(self.characteristics & 0x00000020)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "virtual_address": self.virtual_address,
            "virtual_size": self.virtual_size,
            "raw_pointer": self.raw_pointer,
            "raw_size": self.raw_size,
            "characteristics": self.characteristics,
            "executable": self.executable,
            "writable": self.writable,
        }


@dataclass(frozen=True)
class ImportedSymbol:
    module: str
    name: "str | None"
    ordinal: "int | None"


@dataclass
class PeImage:
    path: Path
    data: bytes
    machine: int
    is_64: bool
    number_of_sections: int
    timestamp: int
    characteristics: int
    optional_header_offset: int
    section_alignment: int
    file_alignment: int
    image_base: int
    size_of_image: int
    size_of_headers: int
    subsystem: int
    dll_characteristics: int
    entry_point_rva: int
    checksum: int
    directories: list[tuple[int, int]]
    sections: list[Section]
    imports: list[ImportedSymbol] = field(default_factory=list)

    # ---- derived -------------------------------------------------------
    @property
    def architecture(self) -> str:
        return MACHINE_NAMES.get(self.machine, f"0x{self.machine:04X}")

    @property
    def bitness(self) -> int:
        return 64 if self.is_64 else 32

    @property
    def directory_debug(self) -> tuple[int, int]:
        return self.directories[DIR_DEBUG] if len(self.directories) > DIR_DEBUG else (0, 0)

    @property
    def directory_reloc(self) -> tuple[int, int]:
        return self.directories[DIR_RELOC] if len(self.directories) > DIR_RELOC else (0, 0)

    @property
    def directory_import(self) -> tuple[int, int]:
        return self.directories[DIR_IMPORT] if len(self.directories) > DIR_IMPORT else (0, 0)

    @property
    def directory_export(self) -> tuple[int, int]:
        return self.directories[DIR_EXPORT] if len(self.directories) > DIR_EXPORT else (0, 0)

    def rva_to_offset(self, rva: int) -> int:
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    raise PeError(f"rva 0x{rva:X} lies in uninitialised section {section.name!r}")
                return section.raw_pointer + delta
        if rva < self.size_of_headers:
            return rva
        raise PeError(f"rva 0x{rva:X} is not mapped by any section")

    def read_rva(self, rva: int, size: int) -> bytes:
        offset = self.rva_to_offset(rva)
        if offset + size > len(self.data):
            raise PeError(f"read past end of file at rva 0x{rva:X}")
        return self.data[offset: offset + size]

    def read_cstring(self, rva: int, limit: int = 512) -> str:
        offset = self.rva_to_offset(rva)
        end = self.data.find(b"\x00", offset, min(offset + limit, len(self.data)))
        if end < 0:
            raise PeError(f"unterminated string at rva 0x{rva:X}")
        return self.data[offset:end].decode("ascii", "replace")

    def section_for_rva(self, rva: int) -> "Section | None":
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                return section
        return None

    def summary(self) -> dict:
        return {
            "path": str(self.path),
            "size": len(self.data),
            "architecture": self.architecture,
            "bitness": self.bitness,
            "image_base": f"0x{self.image_base:X}",
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "entry_point_rva": f"0x{self.entry_point_rva:X}",
            "subsystem": SUBSYSTEM_NAMES.get(self.subsystem, str(self.subsystem)),
            "sections": [s.to_dict() for s in self.sections],
            "imports": [
                {"module": i.module, "name": i.name, "ordinal": i.ordinal}
                for i in self.imports
            ],
            "directories": {
                "export": self.directory_export,
                "import": self.directory_import,
                "reloc": self.directory_reloc,
                "debug": self.directory_debug,
            },
        }


def parse_file(path: "str | Path") -> PeImage:
    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise PeError(f"cannot read {source}: {exc}") from exc
    return parse_bytes(data, source)


def parse_bytes(data: bytes, source: "Path | None" = None) -> PeImage:
    if len(data) < 0x40:
        raise PeError("file is smaller than a DOS header")
    if struct.unpack_from("<H", data, 0)[0] != IMAGE_DOS_SIGNATURE:
        raise PeError("missing MZ signature")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data):
        raise PeError("e_lfanew points past end of file")
    if struct.unpack_from("<I", data, e_lfanew)[0] != IMAGE_NT_SIGNATURE:
        raise PeError("missing PE signature")

    file_header = e_lfanew + 4
    (
        machine,
        number_of_sections,
        timestamp,
        _symbol_table,
        _number_of_symbols,
        optional_header_size,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, file_header)

    optional = file_header + 20
    if optional_header_size < 0x60:
        raise PeError("optional header is truncated")
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x10B:
        is_64 = False
    elif magic == 0x20B:
        is_64 = True
    else:
        raise PeError(f"unknown optional header magic 0x{magic:04X}")

    entry_point_rva = struct.unpack_from("<I", data, optional + 16)[0]
    if is_64:
        image_base = struct.unpack_from("<Q", data, optional + 24)[0]
    else:
        image_base = struct.unpack_from("<I", data, optional + 28)[0]

    section_alignment = struct.unpack_from("<I", data, optional + 32)[0]
    file_alignment = struct.unpack_from("<I", data, optional + 36)[0]
    size_of_image = struct.unpack_from("<I", data, optional + 56)[0]
    size_of_headers = struct.unpack_from("<I", data, optional + 60)[0]
    checksum = struct.unpack_from("<I", data, optional + 64)[0]
    subsystem = struct.unpack_from("<H", data, optional + 68)[0]
    dll_characteristics = struct.unpack_from("<H", data, optional + 70)[0]

    directory_count_offset = optional + (108 if is_64 else 92)
    directory_base = optional + (112 if is_64 else 96)
    directory_count = struct.unpack_from("<I", data, directory_count_offset)[0]
    directory_count = min(directory_count, 16)

    directories: list[tuple[int, int]] = []
    for index in range(directory_count):
        entry = directory_base + index * 8
        if entry + 8 > optional + optional_header_size:
            break
        directories.append(struct.unpack_from("<II", data, entry))
    while len(directories) < 16:
        directories.append((0, 0))

    section_table = optional + optional_header_size
    sections: list[Section] = []
    for index in range(number_of_sections):
        entry = section_table + index * 40
        if entry + 40 > len(data):
            raise PeError("section table runs past end of file")
        raw_name = data[entry: entry + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", data, entry + 8
        )
        section_characteristics = struct.unpack_from("<I", data, entry + 36)[0]
        sections.append(
            Section(
                name=name,
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                raw_size=raw_size,
                raw_pointer=raw_pointer,
                characteristics=section_characteristics,
            )
        )

    image = PeImage(
        path=source or Path("<memory>"),
        data=data,
        machine=machine,
        is_64=is_64,
        number_of_sections=number_of_sections,
        timestamp=timestamp,
        characteristics=characteristics,
        optional_header_offset=optional,
        section_alignment=section_alignment,
        file_alignment=file_alignment,
        image_base=image_base,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        subsystem=subsystem,
        dll_characteristics=dll_characteristics,
        entry_point_rva=entry_point_rva,
        checksum=checksum,
        directories=directories,
        sections=sections,
    )
    image.imports = _read_imports(image)
    return image


def _read_imports(image: PeImage) -> list[ImportedSymbol]:
    import_rva, import_size = image.directory_import
    if not import_rva:
        return []

    imports: list[ImportedSymbol] = []
    thunk_size = 8 if image.is_64 else 4
    ordinal_flag = (1 << 63) if image.is_64 else (1 << 31)
    descriptor_offset = image.rva_to_offset(import_rva)

    for index in range(4096):  # hard ceiling on a corrupted descriptor chain
        entry = descriptor_offset + index * 20
        if entry + 20 > len(image.data):
            break
        original_first_thunk, _stamp, _chain, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", image.data, entry
        )
        if not (original_first_thunk or name_rva or first_thunk):
            break
        try:
            module = image.read_cstring(name_rva)
        except PeError:
            module = "<unreadable>"

        thunk_rva = original_first_thunk or first_thunk
        if thunk_rva:
            try:
                thunk_offset = image.rva_to_offset(thunk_rva)
            except PeError:
                thunk_offset = -1
            for slot in range(8192):
                cursor = thunk_offset + slot * thunk_size
                if thunk_offset < 0 or cursor + thunk_size > len(image.data):
                    break
                value = int.from_bytes(image.data[cursor: cursor + thunk_size], "little")
                if value == 0:
                    break
                if value & ordinal_flag:
                    imports.append(
                        ImportedSymbol(module=module, name=None, ordinal=value & 0xFFFF)
                    )
                else:
                    try:
                        symbol = image.read_cstring((value & 0x7FFFFFFF) + 2)
                    except PeError:
                        symbol = "<unreadable>"
                    imports.append(ImportedSymbol(module=module, name=symbol, ordinal=None))
    return imports


def validate_for_injection(path: "str | Path", expected_bitness: "int | None" = None) -> dict:
    """Fail-closed preflight used by `inject validate` and the MCP planner."""
    problems: list[str] = []
    notes: list[str] = []
    try:
        image = parse_file(path)
    except PeError as exc:
        return {"ok": False, "path": str(path), "problems": [str(exc)], "notes": []}

    if image.subsystem != 2:
        notes.append(f"subsystem is {SUBSYSTEM_NAMES.get(image.subsystem, image.subsystem)}, not GUI")
    if image.entry_point_rva == 0 and image.directory_export[0] == 0:
        problems.append("image has neither an entry point nor an export directory")
    elif image.directory_export[0] == 0:
        notes.append("no export directory: loading depends on the entry point alone")
    if len(image.sections) == 0:
        problems.append("image has no sections")
    if image.size_of_image == 0:
        problems.append("SizeOfImage is zero")
    if expected_bitness and image.bitness != expected_bitness:
        problems.append(
            f"bitness mismatch: dll is {image.bitness}-bit, target is {expected_bitness}-bit"
        )
    if image.directory_reloc[0] == 0 and image.is_64:
        notes.append("no relocation table: image can only load at its preferred base")

    return {
        "ok": not problems,
        "path": str(path),
        "architecture": image.architecture,
        "bitness": image.bitness,
        "entry_point_rva": f"0x{image.entry_point_rva:X}",
        "sections": len(image.sections),
        "imports": len({i.module for i in image.imports}),
        "has_relocations": image.directory_reloc[0] != 0,
        "problems": problems,
        "notes": notes,
    }
