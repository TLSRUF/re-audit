"""ELF / PE / Mach-O binary security posture analysis via LIEF.

Checks compile-time/link-time exploit mitigations (NX, PIE/ASLR, RELRO,
stack canary, CFG, SafeSEH, high-entropy ASLR, Authenticode signature, unsafe
ELF RPATH/RUNPATH, memory that is both writable and executable, ELF text
relocations, Mach-O code signature) and flags imported
functions that are historically associated with memory-corruption bugs.
This is a static, read-only inspection -- it never executes the target.
"""
from __future__ import annotations

import itertools
import struct
from dataclasses import dataclass, field

import lief

from re_audit.limits import check_file_size

RISKY_IMPORTS = {
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf",
    "system", "popen", "exec", "execve", "execl", "execvp",
    "memcpy", "alloca", "strncpy",  # flagged only as "review usage", not inherently unsafe
    "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW",
    "LoadLibraryA", "LoadLibraryW", "VirtualAlloc", "VirtualProtect", "WriteProcessMemory",
}


# For a PE, `signed` is whether an Authenticode signature is embedded in the file. Most Windows
# system binaries (notepad.exe, ...) are signed through a catalog instead, which is not read here.
_PE_NO_EMBEDDED_SIGNATURE = (
    "no embedded Authenticode signature; this does not mean the file is unsigned -- most Windows "
    "system files are signed through a catalog, which this check does not read"
)


@dataclass
class MitigationReport:
    format: str
    nx: bool | None = None
    pie_or_aslr: bool | None = None
    relro: str | None = None  # "full" | "partial" | "none" | None (not ELF)
    stack_canary: bool | None = None
    stripped: bool | None = None
    signed: bool | None = None
    cfg: bool | None = None  # Control Flow Guard (PE)
    safe_seh: bool | None = None  # PE
    high_entropy_aslr: bool | None = None  # PE32+ only; None when n/a (32-bit, or no ASLR at all)
    # ELF RPATH/RUNPATH entries that are empty or relative (resolved against the
    # working directory, so a hijackable library search path). $ORIGIN/absolute are fine.
    unsafe_search_paths: list[str] = field(default_factory=list)
    # Loadable regions mapped both writable and executable (ELF PT_LOAD segments,
    # PE sections): injected code can run there without any further mapping.
    writable_executable: list[str] = field(default_factory=list)
    # ELF only: relocations in the text segment (DT_TEXTREL / DF_TEXTREL) force the
    # loader to make code pages writable. None when not ELF or not determinable.
    text_relocations: bool | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class BinaryReport:
    path: str
    format: str
    arch: str | None
    mitigations: MitigationReport
    risky_imports: list[str]
    imports: list[str]
    exports: list[str]
    sections: list[str]


# The search path string comes from the (untrusted) file, so bound the work on it.
_MAX_SEARCH_PATH_CHARS = 65536
_MAX_SEARCH_PATH_ENTRIES = 256
_MAX_DYNAMIC_ENTRIES = 4096
_ORIGIN_TOKENS = ("$ORIGIN", "${ORIGIN}", "$LIB", "${LIB}", "$PLATFORM", "${PLATFORM}")
# Like the dynamic entries, the number of segments/sections is attacker-controlled.
_MAX_REGIONS_SCANNED = 4096
_MAX_REGIONS_KEPT = 64
_MAX_SYMBOLS_SCANNED = 200_000
_ELF_STACK_GUARD_SYMBOLS = frozenset({"__stack_chk_fail", "__stack_chk_guard"})
# Mach-O prefixes every C symbol with an underscore.
_MACHO_STACK_GUARD_SYMBOLS = frozenset({"___stack_chk_fail", "___stack_chk_guard"})


def _unsafe_search_paths(raw: str) -> list[str]:
    """Entries of a colon-separated RPATH/RUNPATH that are not absolute and not
    anchored on $ORIGIN/$LIB/$PLATFORM -- empty, ".", "../x", "lib" and so on."""
    unsafe = []
    for entry in raw[:_MAX_SEARCH_PATH_CHARS].split(":")[:_MAX_SEARCH_PATH_ENTRIES]:
        anchored = entry.startswith("/") or any(
            entry == tok or entry.startswith(tok + "/") for tok in _ORIGIN_TOKENS
        )
        if not anchored:
            unsafe.append(entry)
    return unsafe


def _elf_stack_canary(binary: lief.ELF.Binary) -> bool | None:
    """Whether the image uses stack canaries, judged by an import of the failure handler.

    A dynamically linked image imports `__stack_chk_fail` from libc, so its dynamic
    symbol table says whether the code references it. A statically linked one has no
    dynamic symbols, and the handler is linked in from libc.a whether or not the
    program's own code uses canaries -- there the symbol proves nothing either way, so
    the answer is "unknown" (None) instead of a "no canary" the file does not show."""
    names = [s.name for s in itertools.islice(binary.dynamic_symbols, _MAX_SYMBOLS_SCANNED) if s.name]
    if not names:
        return None
    return any(name in _ELF_STACK_GUARD_SYMBOLS for name in names)


def _analyze_elf(binary: lief.ELF.Binary) -> MitigationReport:
    report = MitigationReport(format="ELF")

    report.nx = binary.has_nx if hasattr(binary, "has_nx") else None

    # LIEF's is_pie is False for a shared library (ET_DYN without an interpreter), but every
    # ET_DYN image is loaded at a randomized base, so a library is not "no PIE".
    try:
        report.pie_or_aslr = bool(binary.is_pie) or binary.header.file_type == lief.ELF.Header.FILE_TYPE.DYN
    except Exception:
        report.pie_or_aslr = None

    try:
        has_relro_segment = any(
            seg.type == lief.ELF.Segment.TYPE.GNU_RELRO for seg in binary.segments
        )
        # Full RELRO requires the GNU_RELRO segment *and* eager symbol
        # binding (BIND_NOW). The presence of a DT_FLAGS/DT_FLAGS_1 entry
        # does not by itself mean BIND_NOW -- that entry is also used for
        # unrelated bits (e.g. DF_1_PIE). The actual NOW bit must be set,
        # or the legacy boolean DT_BIND_NOW tag must be present.
        has_bind_now = binary.has(lief.ELF.DynamicEntry.TAG.BIND_NOW)
        if not has_bind_now and binary.has(lief.ELF.DynamicEntry.TAG.FLAGS):
            flags = binary.get(lief.ELF.DynamicEntry.TAG.FLAGS)
            has_bind_now = flags.has(lief.ELF.DynamicEntryFlags.FLAG.BIND_NOW)
        if not has_bind_now and binary.has(lief.ELF.DynamicEntry.TAG.FLAGS_1):
            flags1 = binary.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)
            has_bind_now = flags1.has(lief.ELF.DynamicEntryFlags.FLAG.NOW)
        if has_relro_segment and has_bind_now:
            report.relro = "full"
        elif has_relro_segment:
            report.relro = "partial"
        else:
            report.relro = "none"
    except Exception:
        report.notes.append("could not determine RELRO")

    try:
        report.stack_canary = _elf_stack_canary(binary)
        if report.stack_canary is None:
            report.notes.append(
                "no dynamic symbols (statically linked): stack-canary use cannot be told from the symbols"
            )
    except Exception:
        report.stack_canary = None
        report.notes.append("could not read dynamic symbols")

    try:
        for entry in itertools.islice(binary.dynamic_entries, _MAX_DYNAMIC_ENTRIES):
            if entry.tag == lief.ELF.DynamicEntry.TAG.RPATH:
                raw = getattr(entry, "rpath", "")
            elif entry.tag == lief.ELF.DynamicEntry.TAG.RUNPATH:
                raw = getattr(entry, "runpath", "")
            else:
                continue
            for bad in _unsafe_search_paths(raw):
                if bad not in report.unsafe_search_paths:
                    report.unsafe_search_paths.append(bad)
    except Exception:
        report.notes.append("could not read RPATH/RUNPATH")

    try:
        load = lief.ELF.Segment.TYPE.LOAD
        writable, executable = lief.ELF.Segment.FLAGS.W, lief.ELF.Segment.FLAGS.X
        for seg in itertools.islice(binary.segments, _MAX_REGIONS_SCANNED):
            # PT_GNU_STACK is left out on purpose: an executable stack is the NX check's finding.
            if seg.type == load and seg.has(writable) and seg.has(executable):
                if len(report.writable_executable) < _MAX_REGIONS_KEPT:
                    report.writable_executable.append(f"LOAD@0x{seg.virtual_address:x}")
    except Exception:
        report.notes.append("could not read segment permissions")

    try:
        textrel = binary.has(lief.ELF.DynamicEntry.TAG.TEXTREL)
        if not textrel and binary.has(lief.ELF.DynamicEntry.TAG.FLAGS):
            textrel = binary.get(lief.ELF.DynamicEntry.TAG.FLAGS).has(lief.ELF.DynamicEntryFlags.FLAG.TEXTREL)
        report.text_relocations = bool(textrel)
    except Exception:
        report.notes.append("could not read text-relocation flags")

    try:
        # No section headers at all means no .symtab either, so that case is "stripped" too.
        report.stripped = not any(
            s.name == ".symtab" for s in itertools.islice(binary.sections, _MAX_REGIONS_SCANNED)
        )
    except Exception:
        report.notes.append("could not tell whether symbols are stripped")

    return report


def _pe_stack_cookie(binary: lief.PE.Binary) -> bool | None:
    """Whether the image carries a /GS stack cookie.

    MSVC links `__security_check_cookie` into the image itself instead of
    importing it, so an import check finds nothing -- on 500 System32 binaries it
    matched none. The reliable marker is the load configuration's SecurityCookie
    field, which holds the address of the cookie and is zero/absent without /GS.
    An image with no code at all (a resource-only DLL) has nothing to protect, so
    that is "not applicable" (None) rather than a missing mitigation.
    """
    if binary.has_configuration and getattr(binary.load_configuration, "security_cookie", 0):
        return True
    if any("__security_check_cookie" in f.name for f in binary.imported_functions):
        return True
    has_code = any(
        lief.PE.Section.CHARACTERISTICS.CNT_CODE in s.characteristics_lists for s in binary.sections
    )
    return False if has_code else None


def _pe_safe_seh(binary: lief.PE.Binary) -> bool | None:
    """SafeSEH, which exists only for 32-bit x86 images (x64 handlers are table-driven
    by design, so it does not apply: None).

    An x86 image is safe if it declares it uses no SEH at all (the NO_SEH flag) or
    registers its handlers in the load configuration's SafeSEH table. The check used
    to be "NO_SEH is absent", which is backwards for images that use no SEH and
    claims a protection for 64-bit images that has no meaning there."""
    if binary.header.machine != lief.PE.Header.MACHINE_TYPES.I386:
        return None
    if lief.PE.OptionalHeader.DLL_CHARACTERISTICS.NO_SEH in binary.optional_header.dll_characteristics_lists:
        return True
    if binary.has_configuration:
        config = binary.load_configuration
        return bool(getattr(config, "se_handler_table", 0) and getattr(config, "se_handler_count", 0))
    return False


def _analyze_pe(binary: lief.PE.Binary) -> MitigationReport:
    report = MitigationReport(format="PE")
    try:
        characteristics = binary.optional_header.dll_characteristics_lists
        report.nx = lief.PE.OptionalHeader.DLL_CHARACTERISTICS.NX_COMPAT in characteristics
        report.pie_or_aslr = lief.PE.OptionalHeader.DLL_CHARACTERISTICS.DYNAMIC_BASE in characteristics
        report.cfg = lief.PE.OptionalHeader.DLL_CHARACTERISTICS.GUARD_CF in characteristics
        # High-entropy ASLR only exists for 64-bit images, and only matters when ASLR is on.
        if report.pie_or_aslr and binary.optional_header.magic == lief.PE.PE_TYPE.PE32_PLUS:
            report.high_entropy_aslr = lief.PE.OptionalHeader.DLL_CHARACTERISTICS.HIGH_ENTROPY_VA in characteristics
    except Exception as exc:
        report.notes.append(f"could not read DLL characteristics: {exc}")

    try:
        report.safe_seh = _pe_safe_seh(binary)
    except Exception:
        report.notes.append("could not determine SafeSEH")

    try:
        report.signed = binary.has_signatures
        if report.signed is False:
            report.notes.append(_PE_NO_EMBEDDED_SIGNATURE)
    except Exception:
        report.signed = None

    try:
        report.stack_canary = _pe_stack_cookie(binary)
    except Exception:
        report.notes.append("could not determine the /GS stack cookie")

    try:
        write, execute = lief.PE.Section.CHARACTERISTICS.MEM_WRITE, lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE
        for section in itertools.islice(binary.sections, _MAX_REGIONS_SCANNED):
            flags = section.characteristics_lists
            if write in flags and execute in flags and len(report.writable_executable) < _MAX_REGIONS_KEPT:
                # A name longer than 8 characters is stored in the COFF string table and the
                # header holds only a reference such as "/4"; show the resolved name.
                resolved = getattr(getattr(section, "coff_string", None), "string", None) or section.name
                report.writable_executable.append(resolved[:60])
    except Exception:
        report.notes.append("could not read section permissions")

    return report


def _macho_nx(binary: lief.MachO.Binary) -> bool:
    """Whether the stack and heap are non-executable.

    64-bit images (x86_64, arm64) always get a non-executable heap, and a non-executable
    stack unless the file asks otherwise with MH_ALLOW_STACK_EXECUTION. MH_NO_HEAP_EXECUTION
    exists for 32-bit i386, whose heap is executable by default; no toolchain sets it for
    64-bit code, so requiring it reported "NX disabled" for every real Mach-O."""
    header = binary.header
    if header.has(lief.MachO.Header.FLAGS.ALLOW_STACK_EXECUTION):
        return False
    if header.cpu_type == lief.MachO.Header.CPU_TYPE.X86:
        return header.has(lief.MachO.Header.FLAGS.NO_HEAP_EXECUTION)
    return True


def _analyze_macho(binary: lief.MachO.Binary) -> MitigationReport:
    report = MitigationReport(format="Mach-O")
    try:
        report.pie_or_aslr = binary.header.has(lief.MachO.Header.FLAGS.PIE)
    except Exception:
        report.notes.append("could not read the header flags")
    try:
        report.nx = _macho_nx(binary)
    except Exception:
        report.notes.append("could not read the header flags")

    try:
        report.signed = bool(binary.has_code_signature)
    except Exception:
        report.notes.append("could not read the code signature")

    try:
        names = (s.name for s in itertools.islice(binary.imported_symbols, _MAX_SYMBOLS_SCANNED))
        report.stack_canary = any(name in _MACHO_STACK_GUARD_SYMBOLS for name in names)
    except Exception:
        report.notes.append("could not read imported symbols")

    try:
        both = 0x2 | 0x4  # VM_PROT_WRITE | VM_PROT_EXECUTE
        for seg in itertools.islice(binary.segments, _MAX_REGIONS_SCANNED):
            if int(seg.init_protection) & both == both and len(report.writable_executable) < _MAX_REGIONS_KEPT:
                report.writable_executable.append(seg.name[:60])
    except Exception:
        report.notes.append("could not read segment protections")
    return report


def _fat_slice_count(path: str) -> int:
    """Architecture slices in a universal ("fat") Mach-O; 1 for a thin file.

    lief.parse() hands back only the first slice of a universal binary, so the
    other architectures are not analyzed, and the report should say so."""
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return 1
    if len(head) == 8 and head[:4] == b"\xca\xfe\xba\xbe":
        return struct.unpack(">I", head[4:])[0]
    return 1


def analyze(path: str) -> BinaryReport:
    check_file_size(path)
    binary = lief.parse(path)
    if binary is None:
        raise ValueError(f"LIEF could not parse '{path}' as ELF/PE/Mach-O")

    if isinstance(binary, lief.ELF.Binary):
        mitigations = _analyze_elf(binary)
        arch = str(binary.header.machine_type)
    elif isinstance(binary, lief.PE.Binary):
        mitigations = _analyze_pe(binary)
        arch = str(binary.header.machine)
    elif isinstance(binary, lief.MachO.Binary):
        mitigations = _analyze_macho(binary)
        arch = str(binary.header.cpu_type)
        slices = _fat_slice_count(path)
        if slices > 1:
            mitigations.notes.append(
                f"universal binary: only the first of {slices} architecture slices ({arch}) was analyzed"
            )
    else:
        mitigations = MitigationReport(format="unknown")
        arch = None

    try:
        imports = sorted({f.name for f in binary.imported_functions})
    except Exception:
        imports = []
    try:
        exports = sorted({f.name for f in binary.exported_functions})
    except Exception:
        exports = []

    risky_lower = {r.lower() for r in RISKY_IMPORTS}
    risky = sorted(i for i in imports if i.lower().lstrip("_") in risky_lower)
    # Capped like imports/exports above: a legitimate binary could have a
    # huge-but-real section count, and nothing should iterate an unbounded
    # list just to render a report.
    sections = [s.name for s in binary.sections][:500] if hasattr(binary, "sections") else []

    return BinaryReport(
        path=path,
        format=mitigations.format,
        arch=arch,
        mitigations=mitigations,
        risky_imports=risky,
        imports=imports[:500],
        exports=exports[:500],
        sections=sections,
    )
