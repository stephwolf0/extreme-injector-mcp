"""Synthetic PE fixtures: a minimal PE32 DLL with one export and no resources."""

from __future__ import annotations

import struct

DOS_STUB_SIZE = 0x80
SECTION_TABLE_OFFSET = DOS_STUB_SIZE + 4 + 20 + 0xE0  # 0x178
SIZE_OF_HEADERS = 0x200
TEXT_RVA = 0x1000
TEXT_RAW = 0x200
TEXT_SIZE = 0x200


def build_minimal_dll(entry_rva: int = 0x1000) -> bytes:
    image = bytearray(SIZE_OF_HEADERS + TEXT_SIZE)

    # ---- DOS header ----------------------------------------------------
    struct.pack_into("<H", image, 0x00, 0x5A4D)
    struct.pack_into("<H", image, 0x02, 0x90)
    struct.pack_into("<H", image, 0x04, 0x03)
    struct.pack_into("<I", image, 0x3C, DOS_STUB_SIZE)

    # ---- NT headers ----------------------------------------------------
    nt = DOS_STUB_SIZE
    struct.pack_into("<I", image, nt, 0x00004550)
    file_header = nt + 4
    struct.pack_into("<HHIIIHH", image, file_header, 0x014C, 1, 0x60000000, 0, 0, 0xE0, 0x2102)

    opt = file_header + 20
    struct.pack_into("<H", image, opt + 0, 0x10B)          # PE32
    image[opt + 2] = 9                                     # linker major
    struct.pack_into("<I", image, opt + 4, TEXT_SIZE)      # SizeOfCode
    struct.pack_into("<I", image, opt + 8, 0)              # SizeOfInitializedData
    struct.pack_into("<I", image, opt + 16, entry_rva)     # AddressOfEntryPoint
    struct.pack_into("<I", image, opt + 20, TEXT_RVA)      # BaseOfCode
    struct.pack_into("<I", image, opt + 24, TEXT_RVA)      # BaseOfData
    struct.pack_into("<I", image, opt + 28, 0x10000000)    # ImageBase
    struct.pack_into("<I", image, opt + 32, 0x1000)        # SectionAlignment
    struct.pack_into("<I", image, opt + 36, 0x200)         # FileAlignment
    struct.pack_into("<H", image, opt + 40, 6)             # MajorOperatingSystemVersion
    struct.pack_into("<H", image, opt + 48, 6)             # MajorSubsystemVersion
    struct.pack_into("<I", image, opt + 56, 0x2000)        # SizeOfImage
    struct.pack_into("<I", image, opt + 60, SIZE_OF_HEADERS)
    struct.pack_into("<H", image, opt + 68, 2)             # IMAGE_SUBSYSTEM_WINDOWS_GUI
    struct.pack_into("<H", image, opt + 70, 0x0140)        # DllCharacteristics
    struct.pack_into("<I", image, opt + 72, 0x100000)
    struct.pack_into("<I", image, opt + 76, 0x1000)
    struct.pack_into("<I", image, opt + 80, 0x100000)
    struct.pack_into("<I", image, opt + 84, 0x1000)
    struct.pack_into("<I", image, opt + 92, 16)            # NumberOfRvaAndSizes

    directories = opt + 96
    struct.pack_into("<II", image, directories + 0 * 8, TEXT_RVA, 0x50)  # export
    struct.pack_into("<II", image, directories + 1 * 8, TEXT_RVA + 0x100, 40)  # import

    # ---- .text ---------------------------------------------------------
    text = bytearray(TEXT_SIZE)

    def put(offset: int, payload: bytes) -> int:
        text[offset: offset + len(payload)] = payload
        return TEXT_RVA + offset

    export_dir = 0x00
    eat_offset = 0x40
    names_offset = 0x50
    ordinals_offset = 0x60
    dll_name_offset = 0x70
    func_name_offset = 0x80
    code_offset = 0x90

    dll_name_rva = put_section_rva(dll_name_offset)
    func_name_rva = put_section_rva(func_name_offset)
    code_rva = put_section_rva(code_offset)
    eat_rva = put_section_rva(eat_offset)
    names_rva = put_section_rva(names_offset)
    ordinals_rva = put_section_rva(ordinals_offset)

    __ = put(dll_name_offset, b"fixture.dll\x00")
    __ = put(func_name_offset, b"FixtureExport\x00")
    __ = put(code_offset, b"\x31\xC0\x40\xC3")  # xor eax,eax; inc eax; ret
    __ = put(eat_offset, struct.pack("<I", code_rva))
    __ = put(names_offset, struct.pack("<I", func_name_rva))
    __ = put(ordinals_offset, struct.pack("<H", 0))

    export = struct.pack(
        "<IIHHIIIIIII",
        0,
        0x50000000,
        0,
        0,
        dll_name_rva,
        1,
        1,
        1,
        eat_rva,
        names_rva,
        ordinals_rva,
    )
    __ = put(export_dir, export)

    # ---- one import descriptor: kernel32!GetProcAddress -----------------
    import_offset = 0x100
    module_name_offset = 0x120
    thunk_offset = 0x140
    hint_name_offset = 0x148

    module_name_rva = put_section_rva(module_name_offset)
    thunk_rva = put_section_rva(thunk_offset)
    hint_name_rva = put_section_rva(hint_name_offset)

    __ = put(module_name_offset, b"kernel32.dll\x00")
    __ = put(thunk_offset, struct.pack("<I", hint_name_rva) + b"\x00" * 4)
    __ = put(hint_name_offset, struct.pack("<H", 0) + b"GetProcAddress\x00")
    __ = put(
        import_offset,
        struct.pack("<IIIII", thunk_rva, 0, 0, module_name_rva, thunk_rva),
    )
    # terminator descriptor
    __ = put(import_offset + 20, b"\x00" * 20)

    image[TEXT_RAW: TEXT_RAW + TEXT_SIZE] = text

    # ---- section table --------------------------------------------------
    entry = SECTION_TABLE_OFFSET
    image[entry: entry + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", image, entry + 8, 0x100, TEXT_RVA, TEXT_SIZE, TEXT_RAW)
    struct.pack_into("<I", image, entry + 36, 0x60000020)  # code | execute | read

    return bytes(image)


def put_section_rva(offset: int) -> int:
    return TEXT_RVA + offset
