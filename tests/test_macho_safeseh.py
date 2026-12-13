"""Mach-O checks (code signature, stack canary, W+X segments, universal binaries)
and the PE SafeSEH field.

The Mach-O images come from tests/fixtures/macho_builder.py: there is no Apple
toolchain on a Windows dev machine or CI runner.
"""
from __future__ import annotations

import glob
from types import SimpleNamespace

import lief
import pytest

from re_audit import report as report_mod
from re_audit.analyzers import binary
from re_audit.rules import RULES
from tests.fixtures.macho_builder import (
    CPU_TYPE_ARM64,
    CPU_TYPE_X86_64,
    RW,
    RWX,
    RX,
    build_fat,
    build_macho,
)

NOTEPAD = r"C:\Windows\System32\notepad.exe"


def _write(tmp_path, data: bytes, name="t.macho") -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def _mit(tmp_path, **kw):
    return binary.analyze(_write(tmp_path, build_macho(**kw))).mitigations


def _rules(path):
    return {f["rule"]: f for f in report_mod.audit_file(path)["findings"]}


# --- the fixture itself --------------------------------------------------------

def test_the_builder_produces_something_lief_fully_reads(tmp_path):
    parsed = lief.parse(_write(tmp_path, build_macho(
        segments=(("__TEXT", RX), ("__DATA", RW)), imports=("_puts", "___stack_chk_fail"), signed=True)))
    assert isinstance(parsed, lief.MachO.Binary)
    assert [s.name for s in parsed.segments] == ["__TEXT", "__DATA"]
    assert {s.name for s in parsed.imported_symbols} == {"_puts", "___stack_chk_fail"}
    assert parsed.has_code_signature


# --- code signature ------------------------------------------------------------

def test_a_signed_macho_is_reported_signed(tmp_path):
    assert _mit(tmp_path, signed=True).signed is True


def test_an_unsigned_macho_is_reported_unsigned(tmp_path):
    assert _mit(tmp_path).signed is False


def test_unsigned_macho_raises_a_low_finding(tmp_path):
    finding = _rules(_write(tmp_path, build_macho()))["binary/no-code-signature"]
    assert finding["severity"] == "LOW"


def test_signed_macho_raises_no_signature_finding(tmp_path):
    assert "binary/no-code-signature" not in _rules(_write(tmp_path, build_macho(signed=True)))


def test_the_signature_finding_is_macho_only():
    # notepad.exe is catalog-signed, so it has no *embedded* signature (signed is False):
    # that must not read as "unsigned" for a PE.
    assert binary.analyze(NOTEPAD).mitigations.signed is False
    assert "binary/no-code-signature" not in _rules(NOTEPAD)


# --- stack canary --------------------------------------------------------------

@pytest.mark.parametrize("imports", [("___stack_chk_fail",), ("___stack_chk_guard",), ("_puts", "___stack_chk_fail")])
def test_importing_a_stack_guard_symbol_means_a_canary(tmp_path, imports):
    assert _mit(tmp_path, imports=imports).stack_canary is True


@pytest.mark.parametrize("imports", [(), ("_puts",), ("__stack_chk_fail",), ("_stack_chk_fail_not",)])
def test_without_the_macho_prefixed_symbol_there_is_no_canary(tmp_path, imports):
    # "__stack_chk_fail" is the ELF spelling; Mach-O prefixes it with one more underscore.
    assert _mit(tmp_path, imports=imports).stack_canary is False


def test_the_symbol_scan_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(binary, "_MAX_SYMBOLS_SCANNED", 1)
    assert _mit(tmp_path, imports=("_puts", "___stack_chk_fail")).stack_canary is False


def test_macho_without_a_canary_raises_the_shared_finding(tmp_path):
    assert "binary/no-stack-canary" in _rules(_write(tmp_path, build_macho(imports=("_puts",))))
    assert "binary/no-stack-canary" not in _rules(_write(tmp_path, build_macho(imports=("___stack_chk_fail",))))


# --- writable + executable segments --------------------------------------------

def test_a_macho_segment_that_is_writable_and_executable_is_reported(tmp_path):
    m = _mit(tmp_path, segments=(("__TEXT", RX), ("__DATA", RWX)))
    assert m.writable_executable == ["__DATA"]
    assert _rules(_write(tmp_path, build_macho(segments=(("__TEXT", RX), ("__DATA", RWX)))))["binary/writable-executable"]


@pytest.mark.parametrize("segments", [(("__TEXT", RX), ("__DATA", RW)), (("__PAGEZERO", 0), ("__TEXT", RX)), (("__X", 4),), (("__W", 2),)])
def test_normal_macho_layouts_are_clean(tmp_path, segments):
    assert _mit(tmp_path, segments=segments).writable_executable == []


def test_the_segment_scan_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(binary, "_MAX_REGIONS_SCANNED", 1)
    m = _mit(tmp_path, segments=(("__A", RWX), ("__B", RWX)))
    assert m.writable_executable == ["__A"]


def test_a_clean_signed_macho_raises_none_of_the_new_findings(tmp_path):
    path = _write(tmp_path, build_macho(segments=(("__TEXT", RX), ("__DATA", RW)), imports=("___stack_chk_fail",), signed=True))
    rules = _rules(path)
    assert not {"binary/no-code-signature", "binary/no-stack-canary", "binary/writable-executable"} & set(rules)


# --- universal binaries ----------------------------------------------------------

def _fat(tmp_path):
    thin_x86 = build_macho(cputype=CPU_TYPE_X86_64)
    thin_arm = build_macho(cputype=CPU_TYPE_ARM64, signed=True, imports=("___stack_chk_fail",))
    return _write(tmp_path, build_fat([(CPU_TYPE_X86_64, thin_x86), (CPU_TYPE_ARM64, thin_arm)]), "fat.macho")


def test_a_universal_binary_says_only_the_first_slice_was_analyzed(tmp_path):
    rep = binary.analyze(_fat(tmp_path))
    assert rep.format == "Mach-O"
    assert any("first of 2 architecture slices" in n for n in rep.mitigations.notes)
    # ... and what was analyzed is that first (x86_64, unsigned, no canary) slice, not the arm64 one
    assert rep.mitigations.signed is False and rep.mitigations.stack_canary is False


def test_a_thin_macho_has_no_slice_note(tmp_path):
    assert _mit(tmp_path).notes == []


def test_a_missing_file_counts_as_one_slice(tmp_path):
    assert binary._fat_slice_count(str(tmp_path / "nope")) == 1


# --- PE SafeSEH --------------------------------------------------------------------

_DLLC = lief.PE.OptionalHeader.DLL_CHARACTERISTICS
_MACHINE = lief.PE.Header.MACHINE_TYPES


def _pe(*flags, magic=lief.PE.PE_TYPE.PE32, machine=_MACHINE.I386, table=0, count=0, config=True):
    return SimpleNamespace(
        optional_header=SimpleNamespace(dll_characteristics_lists=list(flags), magic=magic),
        header=SimpleNamespace(machine=machine),
        has_configuration=config,
        load_configuration=SimpleNamespace(se_handler_table=table, se_handler_count=count),
    )


def test_safeseh_does_not_apply_to_64bit_images():
    assert binary._pe_safe_seh(_pe(magic=lief.PE.PE_TYPE.PE32_PLUS, machine=_MACHINE.AMD64)) is None
    assert binary._pe_safe_seh(_pe(_DLLC.NO_SEH, magic=lief.PE.PE_TYPE.PE32_PLUS, machine=_MACHINE.AMD64)) is None


def test_safeseh_does_not_apply_to_32bit_arm():
    assert binary._pe_safe_seh(_pe(machine=_MACHINE.ARMNT)) is None


def test_an_x86_image_that_uses_no_seh_is_safe():
    assert binary._pe_safe_seh(_pe(_DLLC.NO_SEH)) is True


def test_an_x86_image_with_a_handler_table_is_safe():
    assert binary._pe_safe_seh(_pe(table=0x401000, count=3)) is True


@pytest.mark.parametrize("kw", [dict(table=0, count=0), dict(table=0x401000, count=0), dict(table=0, count=3), dict(config=False)])
def test_an_x86_image_with_seh_but_no_registered_handlers_is_unsafe(kw):
    assert binary._pe_safe_seh(_pe(**kw)) is False


def test_a_failure_reading_it_leaves_safeseh_unknown_and_says_so():
    broken = SimpleNamespace(
        optional_header=SimpleNamespace(dll_characteristics_lists=[], magic=lief.PE.PE_TYPE.PE32),  # no .header
        has_signatures=False, imported_functions=[], sections=[], has_configuration=False,
    )
    m = binary._analyze_pe(broken)
    assert m.safe_seh is None
    assert any("SafeSEH" in n for n in m.notes)


def test_real_x64_notepad_no_longer_claims_safeseh():
    assert binary.analyze(NOTEPAD).mitigations.safe_seh is None


def _a_real_32bit_pe():
    for path in sorted(glob.glob(r"C:\Windows\SysWOW64\*.exe")):
        parsed = lief.parse(path)
        if isinstance(parsed, lief.PE.Binary) and parsed.optional_header.magic == lief.PE.PE_TYPE.PE32:
            return path
    return None


def test_a_real_32bit_system_binary_has_safeseh():
    path = _a_real_32bit_pe()
    if path is None:
        pytest.skip("no 32-bit system executable on this machine")
    assert binary.analyze(path).mitigations.safe_seh is True
    assert "binary/no-safeseh" not in _rules(path)


def _scan_with(monkeypatch, tmp_path, **mitigations):
    f = tmp_path / "x.exe"
    f.write_bytes(b"MZ" + b"\x00" * 64)
    fake = binary.BinaryReport(
        path=str(f), format="PE", arch="x", risky_imports=[], imports=[], exports=[], sections=[],
        mitigations=binary.MitigationReport(format="PE", nx=True, pie_or_aslr=True, stack_canary=True, **mitigations),
    )
    monkeypatch.setattr(report_mod.binary_analyzer, "analyze", lambda path: fake)
    monkeypatch.setattr(report_mod, "detect_type", lambda path: "pe")
    return {f["rule"]: f for f in report_mod.audit_file(str(f))["findings"]}


@pytest.mark.parametrize("value, flagged", [(False, True), (True, False), (None, False)])
def test_only_a_definite_lack_of_safeseh_raises_the_finding(monkeypatch, tmp_path, value, flagged):
    rules = _scan_with(monkeypatch, tmp_path, safe_seh=value)
    assert ("binary/no-safeseh" in rules) is flagged
    if flagged:
        assert rules["binary/no-safeseh"]["severity"] == "MEDIUM"


def test_new_rule_ids_are_registered():
    assert {"binary/no-safeseh", "binary/no-code-signature"} <= set(RULES)
