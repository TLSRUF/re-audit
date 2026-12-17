"""Mitigation checks against binaries a real toolchain produced.

The other binary tests use hand-built images (tests/fixtures/) or notepad.exe. Those
cannot catch a mismatch between what the analyzer assumes and what compilers and
linkers really emit: an attribute a newer LIEF renamed, a symbol a static link drags
in, a flag a linker sets by default. Here every binary is compiled with known flags
and the expectation comes from those flags (the ground truth), not from the
analyzer's own output.

Needs a C compiler that targets ELF (gcc/clang on Linux) or Mach-O (clang on macOS).
The tests skip when there is none, so the Windows job skips them; the "real-binaries"
CI job runs them on ubuntu and macOS. Set RE_AUDIT_TEST_CC to use another compiler,
for example an Android NDK clang wrapper.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from re_audit import report
from re_audit.analyzers import binary

ELF_MAGIC = b"\x7fELF"
MACHO_MAGICS = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}

# Every function with an array gets a canary under -fstack-protector-all, so the flag
# alone decides whether the binary has one. memcpy rather than strcpy keeps the
# risky-import finding out of the way of the mitigation findings.
PLAIN = r"""
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) { char buf[64]; memcpy(buf, "hello", 6); puts(buf); return argc; }
"""
# A section that is writable and executable, which lands in a writable+executable LOAD segment.
RWX = PLAIN + r"""
__asm__(".section .rwx,\"awx\",%progbits\n.globl rwx_fn\nrwx_fn:\nret\n.text\n");
"""
# A 64-bit absolute address inside .text: in a shared object that needs a text relocation.
TEXTREL = r"""
int target(void) { return 1; }
__asm__(".text\n.globl reloc_in_text\nreloc_in_text:\n.quad target\n");
"""
LIBRARY = r"""
int answer(void) { return 42; }
"""

# Findings that come from mitigations (risky-imports and the like are not).
MITIGATION_RULES = {
    "binary/nx-disabled", "binary/no-pie", "binary/no-relro", "binary/no-stack-canary",
    "binary/insecure-rpath", "binary/writable-executable", "binary/text-relocations",
}


def _unavailable(reason, *, required_on):
    """Skip, unless the CI job that is meant to run these on `required_on` says it must:
    then a missing toolchain fails, so the job cannot go green without verifying anything."""
    if os.environ.get("RE_AUDIT_REQUIRE_TOOLCHAIN") and (required_on is None or sys.platform.startswith(required_on)):
        pytest.fail(reason)
    pytest.skip(reason)


def _compiler():
    return os.environ.get("RE_AUDIT_TEST_CC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")


def _compile(cc, workdir, name, source, flags):
    src = workdir / f"{name}.c"
    src.write_text(source)
    out = workdir / name
    proc = subprocess.run([cc, *flags, str(src), "-o", str(out)], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=180)
    # A compiler that is there but fails is a broken test setup, not a reason to skip.
    assert proc.returncode == 0, f"{cc} {' '.join(flags)} failed:\n{proc.stdout}\n{proc.stderr}"
    return out


def _output_kind(cc, workdir):
    out = workdir / "probe_kind"
    proc = subprocess.run([cc, "-x", "c", "-", "-o", str(out)], input=PLAIN, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=180)
    for candidate in (out, out.with_suffix(".exe")):
        if proc.returncode == 0 and candidate.exists():
            magic = candidate.read_bytes()[:4]
            if magic == ELF_MAGIC:
                return "elf"
            if magic in MACHO_MAGICS:
                return "macho"
    return None


@pytest.fixture(scope="module")
def toolchain(tmp_path_factory):
    cc = _compiler()
    if cc is None:
        _unavailable("no C compiler on PATH (set RE_AUDIT_TEST_CC)", required_on=None)
    kind = _output_kind(cc, tmp_path_factory.mktemp("kind"))
    if kind is None:
        _unavailable(f"{cc} produces neither ELF nor Mach-O here", required_on=None)
    return cc, kind


@pytest.fixture
def elf_cc(toolchain):
    cc, kind = toolchain
    if kind != "elf":
        _unavailable("the compiler does not produce ELF on this platform", required_on="linux")
    return cc


@pytest.fixture
def macho_cc(toolchain):
    cc, kind = toolchain
    if kind != "macho":
        _unavailable("the compiler does not produce Mach-O on this platform", required_on="darwin")
    return cc


def _analyze(path):
    rep = binary.analyze(str(path))
    # A "could not ..." note means an exception was swallowed and a field silently
    # stayed unknown -- exactly how a renamed LIEF attribute once turned `stripped`
    # into None for every real ELF. Real binaries must analyze cleanly.
    swallowed = [n for n in rep.mitigations.notes if n.startswith("could not")]
    assert not swallowed, swallowed
    return rep


def _mitigation_rules(path):
    findings = report.audit_file(str(path))["findings"]
    return {f["rule"] for f in findings if f["stage"] == "binary"} & MITIGATION_RULES


def _fields(mitigations, expected):
    return {key: getattr(mitigations, key) for key in expected}


# --- ELF: the flags decide the mitigations ---------------------------------

ELF_FLAG_CASES = {
    "hardened": (
        ["-O1", "-fstack-protector-all", "-fPIE", "-pie", "-Wl,-z,relro,-z,now"],
        dict(nx=True, pie_or_aslr=True, relro="full", stack_canary=True, stripped=False,
             unsafe_search_paths=[], writable_executable=[], text_relocations=False),
    ),
    "weak": (
        ["-O0", "-fno-stack-protector", "-no-pie", "-Wl,-z,norelro", "-Wl,-z,execstack"],
        dict(nx=False, pie_or_aslr=False, relro="none", stack_canary=False, stripped=False),
    ),
    "partial-relro": (
        ["-O1", "-fPIE", "-pie", "-Wl,-z,relro,-z,lazy"],
        dict(pie_or_aslr=True, relro="partial"),
    ),
    "stripped": (
        ["-O1", "-s"],
        dict(stripped=True),
    ),
}


@pytest.mark.parametrize("case", ELF_FLAG_CASES)
def test_elf_mitigations_match_the_compile_flags(elf_cc, tmp_path, case):
    flags, expected = ELF_FLAG_CASES[case]
    rep = _analyze(_compile(elf_cc, tmp_path, case, PLAIN, flags))
    assert _fields(rep.mitigations, expected) == expected


def test_elf_symbols_are_reported_as_not_stripped_without_the_s_flag(elf_cc, tmp_path):
    # `stripped` was None on every real ELF before: the analyzer asked LIEF for an
    # attribute that does not exist and swallowed the AttributeError.
    rep = _analyze(_compile(elf_cc, tmp_path, "unstripped", PLAIN, ["-O1"]))
    assert rep.mitigations.stripped is False


@pytest.mark.parametrize("name, flags, unsafe", [
    ("rpath-relative", ["-Wl,--disable-new-dtags", "-Wl,-rpath,lib"], ["lib"]),
    ("runpath-dot", ["-Wl,--enable-new-dtags", "-Wl,-rpath,."], ["."]),
    ("runpath-origin", ["-Wl,--enable-new-dtags", "-Wl,-rpath,$ORIGIN/../lib"], []),
    ("rpath-absolute", ["-Wl,--disable-new-dtags", "-Wl,-rpath,/opt/app/lib"], []),
])
def test_elf_search_path_entries(elf_cc, tmp_path, name, flags, unsafe):
    rep = _analyze(_compile(elf_cc, tmp_path, name, PLAIN, ["-O1", *flags]))
    assert rep.mitigations.unsafe_search_paths == unsafe


# --- ELF: statically linked executables -------------------------------------

def test_static_elf_stack_canary_is_unknown_not_missing(elf_cc, tmp_path):
    # A static link has no dynamic symbols, and libc.a brings __stack_chk_fail along
    # whether or not the program uses canaries, so the symbols cannot answer. This was
    # reported as "no stack canary" for a binary built with -fstack-protector-all.
    path = _compile(elf_cc, tmp_path, "static", PLAIN, ["-O1", "-fstack-protector-all", "-static"])
    rep = _analyze(path)
    assert rep.mitigations.stack_canary is None
    assert any("statically linked" in note for note in rep.mitigations.notes)
    assert "binary/no-stack-canary" not in _mitigation_rules(path)


def test_static_stripped_elf_is_marked_stripped(elf_cc, tmp_path):
    rep = _analyze(_compile(elf_cc, tmp_path, "static-stripped", PLAIN, ["-O1", "-static", "-s"]))
    assert rep.mitigations.stripped is True
    assert rep.mitigations.stack_canary is None


# --- ELF: shared libraries ----------------------------------------------------

def test_shared_library_is_not_reported_as_missing_pie(elf_cc, tmp_path):
    # Every ET_DYN image is loaded at a random base. LIEF's is_pie says False for a
    # library, which became a "no PIE/ASLR" finding on every .so.
    path = _compile(elf_cc, tmp_path, "libclean", LIBRARY, ["-shared", "-fPIC", "-nostdlib"])
    rep = _analyze(path)
    assert rep.mitigations.pie_or_aslr is True
    assert "binary/no-pie" not in _mitigation_rules(path)


def test_text_relocations_are_found_and_absent_in_a_clean_library(elf_cc, tmp_path):
    dirty = _compile(elf_cc, tmp_path, "libtextrel", TEXTREL, ["-shared", "-nostdlib", "-Wl,-z,notext"])
    clean = _compile(elf_cc, tmp_path, "libclean", LIBRARY, ["-shared", "-fPIC", "-nostdlib"])
    assert _analyze(dirty).mitigations.text_relocations is True
    assert "binary/text-relocations" in _mitigation_rules(dirty)
    assert _analyze(clean).mitigations.text_relocations is False


# --- ELF: writable + executable memory ---------------------------------------

def test_writable_executable_segment_is_found_only_when_there_is_one(elf_cc, tmp_path):
    with_rwx = _compile(elf_cc, tmp_path, "rwx", RWX, ["-O1"])
    without = _compile(elf_cc, tmp_path, "norwx", PLAIN, ["-O1"])
    assert _analyze(with_rwx).mitigations.writable_executable
    assert "binary/writable-executable" in _mitigation_rules(with_rwx)
    assert _analyze(without).mitigations.writable_executable == []


# --- ELF: the findings a user actually sees -----------------------------------

def test_weak_elf_gets_every_mitigation_finding(elf_cc, tmp_path):
    path = _compile(elf_cc, tmp_path, "weak", PLAIN,
                    ["-O0", "-fno-stack-protector", "-no-pie", "-Wl,-z,norelro", "-Wl,-z,execstack"])
    assert _mitigation_rules(path) == {
        "binary/nx-disabled", "binary/no-pie", "binary/no-relro", "binary/no-stack-canary",
    }


def test_hardened_elf_gets_no_mitigation_finding(elf_cc, tmp_path):
    path = _compile(elf_cc, tmp_path, "hardened", PLAIN,
                    ["-O1", "-fstack-protector-all", "-fPIE", "-pie", "-Wl,-z,relro,-z,now"])
    assert _mitigation_rules(path) == set()


# --- Mach-O (needs clang on macOS) ---------------------------------------------
# Signature, PIE and canary are checked against what Apple's own tools say about the
# very same file (codesign, otool, nm), so the expectation does not depend on which
# defaults the installed toolchain happens to have.

def _run(*cmd):
    return subprocess.run(list(map(str, cmd)), capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=120)


def _apple_says(path):
    header = _run("otool", "-hv", path).stdout.split()
    imports = _run("nm", "-u", path).stdout
    return dict(
        pie_or_aslr="PIE" in header,
        stack_canary="___stack_chk_fail" in imports,
        signed=_run("codesign", "-dv", path).returncode == 0,
    )


def _try_compile(cc, workdir, name, source, flags):
    """For linker options a newer ld may drop: skip rather than fail when it refuses."""
    src = workdir / f"{name}.c"
    src.write_text(source)
    out = workdir / name
    proc = subprocess.run([cc, *flags, str(src), "-o", str(out)], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=180)
    if proc.returncode != 0:
        pytest.skip(f"this toolchain rejects {' '.join(flags)}: {proc.stderr.strip()[:200]}")
    return out


MACHO_BUILDS = {
    "arm64": ["-O1", "-arch", "arm64"],
    "arm64-canary": ["-O1", "-arch", "arm64", "-fstack-protector-all"],
    "arm64-no-canary": ["-O1", "-arch", "arm64", "-fno-stack-protector"],
    "x86_64": ["-O1", "-arch", "x86_64"],
    "x86_64-canary": ["-O1", "-arch", "x86_64", "-fstack-protector-all"],
    "x86_64-no-canary": ["-O1", "-arch", "x86_64", "-fno-stack-protector"],
}


@pytest.mark.parametrize("case", MACHO_BUILDS)
def test_macho_mitigations_match_what_apples_tools_report(macho_cc, tmp_path, case):
    path = _compile(macho_cc, tmp_path, case, PLAIN, MACHO_BUILDS[case])
    rep = _analyze(path)
    truth = _apple_says(path)
    assert _fields(rep.mitigations, truth) == truth


@pytest.mark.parametrize("case, canary", [
    ("arm64-canary", True), ("arm64-no-canary", False), ("x86_64-canary", True), ("x86_64-no-canary", False),
])
def test_macho_canary_follows_the_flag(macho_cc, tmp_path, case, canary):
    assert _analyze(_compile(macho_cc, tmp_path, case, PLAIN, MACHO_BUILDS[case])).mitigations.stack_canary is canary


@pytest.mark.parametrize("case", ["arm64", "x86_64"])
def test_a_real_macho_is_not_reported_as_nx_disabled(macho_cc, tmp_path, case):
    # The compilers never set MH_NO_HEAP_EXECUTION for 64-bit, and the old check demanded it,
    # so every Mach-O got a HIGH "NX/DEP disabled".
    path = _compile(macho_cc, tmp_path, case, PLAIN, MACHO_BUILDS[case])
    assert _analyze(path).mitigations.nx is True
    assert "binary/nx-disabled" not in _mitigation_rules(path)


def test_a_file_that_allows_stack_execution_is_reported_as_nx_disabled(macho_cc, tmp_path):
    # Apple's current linker rejects -allow_stack_execute, so set MH_ALLOW_STACK_EXECUTION in the
    # header of a real binary and let Apple's own otool confirm that it reads the bit as that flag.
    path = _compile(macho_cc, tmp_path, "stackexec", PLAIN, MACHO_BUILDS["x86_64"])
    data = bytearray(path.read_bytes())
    assert data[:4] == b"\xcf\xfa\xed\xfe"  # thin little-endian 64-bit: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags
    flags_at = 24
    flags = int.from_bytes(data[flags_at:flags_at + 4], "little") | 0x00020000
    data[flags_at:flags_at + 4] = flags.to_bytes(4, "little")
    path.write_bytes(data)
    assert "ALLOW_STACK_EXECUTION" in _run("otool", "-hv", path).stdout
    assert _analyze(path).mitigations.nx is False
    assert "binary/nx-disabled" in _mitigation_rules(path)


def test_macho_without_pie_is_found(macho_cc, tmp_path):
    path = _try_compile(macho_cc, tmp_path, "nopie", PLAIN, ["-O1", "-arch", "x86_64", "-Wl,-no_pie"])
    assert _analyze(path).mitigations.pie_or_aslr is False
    assert "binary/no-pie" in _mitigation_rules(path)


def test_removing_the_signature_makes_it_unsigned(macho_cc, tmp_path):
    path = _compile(macho_cc, tmp_path, "unsign", PLAIN, MACHO_BUILDS["arm64"])
    assert _run("codesign", "--remove-signature", path).returncode == 0
    assert _analyze(path).mitigations.signed is False
    findings = report.audit_file(str(path))["findings"]
    assert "binary/no-code-signature" in {f["rule"] for f in findings}


def test_macho_writable_executable_segment(macho_cc, tmp_path):
    with_rwx = _try_compile(macho_cc, tmp_path, "rwx", PLAIN,
                            ["-O1", "-arch", "x86_64", "-Wl,-segprot,__TEXT,rwx,rwx"])
    without = _compile(macho_cc, tmp_path, "norwx", PLAIN, MACHO_BUILDS["x86_64"])
    assert _analyze(with_rwx).mitigations.writable_executable == ["__TEXT"]
    assert "binary/writable-executable" in _mitigation_rules(with_rwx)
    assert _analyze(without).mitigations.writable_executable == []


def test_universal_binary_says_that_only_one_slice_was_read(macho_cc, tmp_path):
    arm = _compile(macho_cc, tmp_path, "slice-arm", PLAIN, MACHO_BUILDS["arm64"])
    intel = _compile(macho_cc, tmp_path, "slice-x86", PLAIN, MACHO_BUILDS["x86_64"])
    fat = tmp_path / "fat"
    assert _run("lipo", "-create", arm, intel, "-output", fat).returncode == 0
    notes = _analyze(fat).mitigations.notes
    assert any("only the first of 2" in n for n in notes), notes
