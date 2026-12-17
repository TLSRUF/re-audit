"""Hand-builds minimal 64-bit Mach-O images (and fat wrappers) for the analyzer tests.

Same reason as elf_builder.py: this project's dev machines and CI are Windows,
so there is no Apple toolchain to produce real Mach-O files. The images here
carry exactly what `lief.parse()` needs and what the checks read: a header with
a chosen flags word, one LC_SEGMENT_64 per requested segment, an optional symbol
table of undefined (imported) symbols, and an optional LC_CODE_SIGNATURE.

The first segment's file extent covers the whole file. LIEF drops the symbol
table when a segment claims more bytes than the file has, and when the symbol
table lies outside every segment.
"""
from __future__ import annotations

import struct

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2

MH_ALLOW_STACK_EXECUTION = 0x00020000
MH_PIE = 0x00200000
MH_NO_HEAP_EXECUTION = 0x01000000

VM_PROT_READ, VM_PROT_WRITE, VM_PROT_EXECUTE = 1, 2, 4
RX = VM_PROT_READ | VM_PROT_EXECUTE
RW = VM_PROT_READ | VM_PROT_WRITE
RWX = RW | VM_PROT_EXECUTE

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_CODE_SIGNATURE = 0x1D

FAT_MAGIC = 0xCAFEBABE  # the 64-bit variant (0xCAFEBABF) is not read by LIEF, so it is not built here


def build_macho(
    *,
    segments: tuple[tuple[str, int], ...] = (("__TEXT", RX),),
    imports: tuple[str, ...] = (),
    signed: bool = False,
    flags: int = MH_PIE,  # what ld64 emits for x86_64/arm64; MH_NO_HEAP_EXECUTION is an i386-only flag
    cputype: int = CPU_TYPE_X86_64,
) -> bytes:
    """`segments` is (name, initial protection); `imports` are undefined external symbols."""
    header_size = 32
    segment_cmds = [
        struct.pack(
            "<II16sQQQQIIII",
            LC_SEGMENT_64, 72, name.encode(), 0x100000000 + i * 0x1000, 0x1000, 0, 0, prot, prot, 0, 0,
        )
        for i, (name, prot) in enumerate(segments)
    ]

    strtab = b"\x00"
    nlist = b""
    for name in imports:
        nlist += struct.pack("<IBBHQ", len(strtab), 0x01, 0, 0, 0)  # N_UNDF | N_EXT
        strtab += name.encode() + b"\x00"

    cmds_size = sum(map(len, segment_cmds)) + (24 + 80 if imports else 0) + (16 if signed else 0)
    symoff = header_size + cmds_size
    stroff = symoff + len(nlist)
    sigoff = stroff + len(strtab)

    cmds = list(segment_cmds)
    if imports:
        cmds.append(struct.pack("<IIIIII", LC_SYMTAB, 24, symoff, len(imports), stroff, len(strtab)))
        # ilocalsym, nlocalsym, iextdefsym, nextdefsym, iundefsym, nundefsym, then 12 unused words
        cmds.append(struct.pack("<II18I", LC_DYSYMTAB, 80, 0, 0, 0, 0, 0, len(imports), *([0] * 12)))
    if signed:
        cmds.append(struct.pack("<IIII", LC_CODE_SIGNATURE, 16, sigoff, 32))

    body = b"".join(cmds)
    header = struct.pack("<IiiIIIII", MH_MAGIC_64, cputype, 3, MH_EXECUTE, len(cmds), len(body), flags, 0)
    image = header + body + nlist + strtab + (b"\x00" * 32 if signed else b"")

    # Make the first segment's file extent cover the whole image.
    filesize_at = header_size + 8 + 16 + 8 + 8 + 8
    return image[:filesize_at] + struct.pack("<Q", len(image)) + image[filesize_at + 8:]


def build_fat(slices: list[tuple[int, bytes]]) -> bytes:
    """A universal binary wrapping the given (cputype, thin image) slices, 4 KiB aligned."""
    align = 12
    page = 1 << align
    offsets = []
    position = page
    for _, data in slices:
        offsets.append(position)
        position += -(-len(data) // page) * page

    blob = struct.pack(">II", FAT_MAGIC, len(slices))
    for (cputype, data), offset in zip(slices, offsets):
        blob += struct.pack(">iiIII", cputype, 3, offset, len(data), align)
    for (_, data), offset in zip(slices, offsets):
        blob += b"\x00" * (offset - len(blob)) + data
    return blob
