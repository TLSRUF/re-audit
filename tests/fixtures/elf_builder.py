"""Hand-builds minimal, valid ELF64 PIE binaries with a PT_GNU_RELRO segment
and a configurable DT_FLAGS_1 / DT_BIND_NOW dynamic entry.

Exists so the RELRO-classification regression test doesn't depend on a C
toolchain being available (this project's CI and dev machines are Windows).
Produces the exact minimal structure `lief.parse()` needs: ELF header + 3
program headers (LOAD, DYNAMIC, GNU_RELRO) + a dynamic entry table. No
section headers -- re-audit's binary analyzer only reads segments/dynamic
entries for this check, and LIEF parses section-header-less ELFs fine.
"""
from __future__ import annotations

import struct

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_RELRO = 0x6474E552
DT_NULL = 0
DT_FLAGS_1 = 0x6FFFFFFB
DT_BIND_NOW = 24
DF_1_NOW = 0x00000001
DF_1_PIE = 0x08000000


def build_elf(*, bind_now_tag: bool = False, flags_1_now_bit: bool = False) -> bytes:
    """Build a minimal ET_DYN (PIE) ELF64 with a GNU_RELRO segment.

    `bind_now_tag`: include the legacy boolean DT_BIND_NOW tag.
    `flags_1_now_bit`: set DF_1_NOW in the DT_FLAGS_1 entry's value.
    Neither set -> "partial RELRO" (GNU_RELRO segment present, no eager
    binding). Either set -> "full RELRO".
    """
    ehdr_size = 64
    phdr_size = 56
    n_phdr = 3
    phoff = ehdr_size
    dyn_off = phoff + n_phdr * phdr_size

    entries = []
    if bind_now_tag:
        entries.append((DT_BIND_NOW, 0))
    flags1_val = DF_1_PIE | (DF_1_NOW if flags_1_now_bit else 0)
    entries.append((DT_FLAGS_1, flags1_val))
    entries.append((DT_NULL, 0))
    dyn_bytes = b"".join(struct.pack("<qQ", tag, val) for tag, val in entries)
    dyn_size = len(dyn_bytes)

    total_size = dyn_off + dyn_size
    vaddr_base = 0x1000  # file offset == vaddr for this minimal layout

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,          # e_type = ET_DYN
        62,         # e_machine = EM_X86_64
        1,          # e_version
        0,          # e_entry
        phoff,
        0,          # e_shoff
        0,          # e_flags
        ehdr_size,
        phdr_size,
        n_phdr,
        0, 0, 0,    # e_shentsize, e_shnum, e_shstrndx
    )

    def phdr(p_type, p_flags, offset, size):
        return struct.pack(
            "<IIQQQQQQ",
            p_type, p_flags, offset, vaddr_base + offset, vaddr_base + offset,
            size, size, 0x1000,
        )

    phdrs = (
        phdr(PT_LOAD, 6, 0, total_size)
        + phdr(PT_DYNAMIC, 6, dyn_off, dyn_size)
        + phdr(PT_GNU_RELRO, 4, dyn_off, dyn_size)
    )

    return ehdr + phdrs + dyn_bytes


def build_elf_no_relro() -> bytes:
    """A dynamic ELF with no GNU_RELRO segment at all -> relro should be "none"."""
    ehdr_size = 64
    phdr_size = 56
    n_phdr = 2  # LOAD, DYNAMIC only
    phoff = ehdr_size
    dyn_off = phoff + n_phdr * phdr_size

    dyn_bytes = struct.pack("<qQ", DT_NULL, 0)
    dyn_size = len(dyn_bytes)
    total_size = dyn_off + dyn_size
    vaddr_base = 0x1000

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 3, 62, 1, 0, phoff, 0, 0, ehdr_size, phdr_size, n_phdr, 0, 0, 0,
    )

    def phdr(p_type, p_flags, offset, size):
        return struct.pack(
            "<IIQQQQQQ",
            p_type, p_flags, offset, vaddr_base + offset, vaddr_base + offset,
            size, size, 0x1000,
        )

    phdrs = phdr(PT_LOAD, 6, 0, total_size) + phdr(PT_DYNAMIC, 6, dyn_off, dyn_size)
    return ehdr + phdrs + dyn_bytes


DT_STRTAB = 5
DT_STRSZ = 10
DT_RPATH = 15
DT_RUNPATH = 29


def build_elf_with_search_path(*, rpath: str | None = None, runpath: str | None = None) -> bytes:
    """A dynamic PIE ELF64 whose DT_RPATH and/or DT_RUNPATH hold the given strings.

    The strings live in a real string table (DT_STRTAB/DT_STRSZ), so LIEF reads
    them back exactly as it would from a toolchain-built binary.
    """
    ehdr_size = 64
    phdr_size = 56
    n_phdr = 2  # LOAD, DYNAMIC
    phoff = ehdr_size
    dyn_off = phoff + n_phdr * phdr_size
    vaddr_base = 0x1000

    # String table: index 0 is the empty string, then one NUL-terminated string per entry.
    strtab = b"\x00"
    offsets: dict[int, int] = {}
    for tag, value in ((DT_RPATH, rpath), (DT_RUNPATH, runpath)):
        if value is not None:
            offsets[tag] = len(strtab)
            strtab += value.encode() + b"\x00"

    n_entries = 2 + len(offsets) + 1  # STRTAB, STRSZ, the path entries, NULL
    dyn_size = n_entries * 16
    strtab_off = dyn_off + dyn_size
    total_size = strtab_off + len(strtab)

    entries = [(DT_STRTAB, vaddr_base + strtab_off), (DT_STRSZ, len(strtab))]
    entries += [(tag, off) for tag, off in offsets.items()]
    entries.append((DT_NULL, 0))
    dyn_bytes = b"".join(struct.pack("<qQ", tag, val) for tag, val in entries)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 3, 62, 1, 0, phoff, 0, 0, ehdr_size, phdr_size, n_phdr, 0, 0, 0,
    )

    def phdr(p_type, p_flags, offset, size):
        return struct.pack(
            "<IIQQQQQQ",
            p_type, p_flags, offset, vaddr_base + offset, vaddr_base + offset,
            size, size, 0x1000,
        )

    phdrs = phdr(PT_LOAD, 6, 0, total_size) + phdr(PT_DYNAMIC, 6, dyn_off, dyn_size)
    return ehdr + phdrs + dyn_bytes + strtab


PT_GNU_STACK = 0x6474E551
DT_TEXTREL = 22
DT_FLAGS = 30
DF_TEXTREL = 0x4
PF_X, PF_W, PF_R = 1, 2, 4


def build_elf_with_layout(
    *,
    load_flags: tuple[int, ...] = (PF_R | PF_X, PF_R | PF_W),
    gnu_stack_flags: int | None = None,
    textrel_tag: bool = False,
    df_textrel: bool = False,
) -> bytes:
    """A dynamic PIE ELF64 with one PT_LOAD per entry of `load_flags` (PF_* bits),
    an optional PT_GNU_STACK, and optionally DT_TEXTREL and/or DF_TEXTREL.

    The default layout is what a normal toolchain emits: a read+execute text
    segment and a read+write data segment. Each extra LOAD maps its own 16-byte
    slice after the first one's, so the segments do not overlap in the file.
    """
    ehdr_size = 64
    phdr_size = 56
    n_phdr = len(load_flags) + 1 + (1 if gnu_stack_flags is not None else 0)
    phoff = ehdr_size
    dyn_off = phoff + n_phdr * phdr_size
    vaddr_base = 0x1000

    entries = []
    if textrel_tag:
        entries.append((DT_TEXTREL, 0))
    if df_textrel:
        entries.append((DT_FLAGS, DF_TEXTREL))
    entries.append((DT_NULL, 0))
    dyn_bytes = b"".join(struct.pack("<qQ", tag, val) for tag, val in entries)
    dyn_size = len(dyn_bytes)

    first_size = dyn_off + dyn_size
    slice_size = 16
    total_size = first_size + slice_size * (len(load_flags) - 1)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 3, 62, 1, 0, phoff, 0, 0, ehdr_size, phdr_size, n_phdr, 0, 0, 0,
    )

    def phdr(p_type, p_flags, offset, size):
        return struct.pack(
            "<IIQQQQQQ",
            p_type, p_flags, offset, vaddr_base + offset, vaddr_base + offset,
            size, size, 0x1000,
        )

    phdrs = phdr(PT_LOAD, load_flags[0], 0, first_size)
    for i, flags in enumerate(load_flags[1:]):
        phdrs += phdr(PT_LOAD, flags, first_size + i * slice_size, slice_size)
    phdrs += phdr(PT_DYNAMIC, PF_R | PF_W, dyn_off, dyn_size)
    if gnu_stack_flags is not None:
        phdrs += struct.pack("<IIQQQQQQ", PT_GNU_STACK, gnu_stack_flags, 0, 0, 0, 0, 0, 0x10)
    return ehdr + phdrs + dyn_bytes + b"\x00" * (total_size - first_size)
