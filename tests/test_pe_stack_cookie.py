"""PE stack-cookie (/GS) detection.

The check used to look for an *imported* `__security_check_cookie`. MSVC links
that function into the image instead, so the import never appears and every PE
was reported as having no stack canary (0 of 500 System32 binaries matched).
The reliable marker is the load configuration's SecurityCookie address.
"""
from __future__ import annotations

from types import SimpleNamespace

import lief
import pytest

from re_audit import report as report_mod
from re_audit.analyzers import binary

_CHAR = lief.PE.Section.CHARACTERISTICS
_CODE = SimpleNamespace(characteristics_lists=[_CHAR.CNT_CODE, _CHAR.MEM_EXECUTE, _CHAR.MEM_READ])
_DATA = SimpleNamespace(characteristics_lists=[_CHAR.CNT_INITIALIZED_DATA, _CHAR.MEM_READ])


def _pe(*, cookie=None, sections=(_CODE, _DATA), imports=()):
    """A stand-in PE. `cookie=None` means no load configuration at all."""
    return SimpleNamespace(
        has_configuration=cookie is not None,
        load_configuration=SimpleNamespace(security_cookie=cookie or 0),
        sections=list(sections),
        imported_functions=[SimpleNamespace(name=n) for n in imports],
    )


def test_a_registered_security_cookie_means_a_stack_canary():
    assert binary._pe_stack_cookie(_pe(cookie=0x140034400)) is True


def test_load_config_without_a_cookie_is_a_missing_canary():
    assert binary._pe_stack_cookie(_pe(cookie=0)) is False


def test_no_load_config_on_an_image_with_code_is_a_missing_canary():
    assert binary._pe_stack_cookie(_pe(cookie=None)) is False


def test_an_image_without_code_is_not_applicable():
    # A resource-only DLL has no functions to protect: not a missing mitigation.
    assert binary._pe_stack_cookie(_pe(cookie=None, sections=[_DATA])) is None
    assert binary._pe_stack_cookie(_pe(cookie=0, sections=[_DATA])) is None


def test_a_cookie_wins_even_without_code_sections():
    assert binary._pe_stack_cookie(_pe(cookie=0x1000, sections=[_DATA])) is True


def test_the_legacy_import_still_counts():
    assert binary._pe_stack_cookie(_pe(cookie=None, imports=["__security_check_cookie"])) is True


def test_unrelated_imports_do_not_count():
    assert binary._pe_stack_cookie(_pe(cookie=None, imports=["memcpy", "CreateFileW"])) is False


def test_a_parse_failure_leaves_the_canary_unknown_and_says_so():
    broken = SimpleNamespace(
        optional_header=SimpleNamespace(dll_characteristics_lists=[], magic=lief.PE.PE_TYPE.PE32_PLUS),
        has_signatures=False,
        imported_functions=[],  # no has_configuration/sections -> AttributeError inside the check
    )
    m = binary._analyze_pe(broken)
    assert m.stack_canary is None
    assert any("stack cookie" in n for n in m.notes)


# --- the real file ----------------------------------------------------------

def test_real_notepad_has_its_stack_cookie_detected():
    assert binary.analyze(r"C:\Windows\System32\notepad.exe").mitigations.stack_canary is True


def test_scan_of_notepad_no_longer_reports_a_missing_canary():
    data = report_mod.audit_file(r"C:\Windows\System32\notepad.exe")
    assert "binary/no-stack-canary" not in {f["rule"] for f in data["findings"]}


# --- how the finding is raised ---------------------------------------------

def _scan_with_canary(monkeypatch, tmp_path, value):
    """Run audit_file on a tiny PE-looking file with the analyzer result stubbed."""
    f = tmp_path / "x.exe"
    f.write_bytes(b"MZ" + b"\x00" * 64)
    fake = binary.BinaryReport(
        path=str(f), format="PE", arch="x", risky_imports=[], imports=[], exports=[], sections=[],
        mitigations=binary.MitigationReport(format="PE", nx=True, pie_or_aslr=True, stack_canary=value),
    )
    monkeypatch.setattr(report_mod.binary_analyzer, "analyze", lambda path: fake)
    monkeypatch.setattr(report_mod, "detect_type", lambda path: "pe")
    return report_mod.audit_file(str(f))


@pytest.mark.parametrize("value, flagged", [(False, True), (True, False), (None, False)])
def test_only_a_definite_absence_raises_the_finding(monkeypatch, tmp_path, value, flagged):
    data = _scan_with_canary(monkeypatch, tmp_path, value)
    assert ("binary/no-stack-canary" in {f["rule"] for f in data["findings"]}) is flagged
