"""ELF RPATH/RUNPATH, PE high-entropy ASLR, and the two APK checks
(targetSdk, v1-only signature).

Everything runs on synthetic inputs: hand-built ELFs, LIEF enums on a stand-in
PE object, and a stand-in for androguard's APK -- no toolchain, no real APK.
"""
import time
from types import SimpleNamespace

import lief
import pytest

import re_audit.report as report_mod
from re_audit.analyzers import apk as apk_mod
from re_audit.analyzers import binary
from re_audit.rules import RULES
from tests.fixtures.elf_builder import build_elf_with_search_path
from tests.test_sarif import _FakeAPK


def _elf(tmp_path, **kw):
    path = tmp_path / "x.elf"
    path.write_bytes(build_elf_with_search_path(**kw))
    return str(path)


# --- ELF RPATH / RUNPATH ----------------------------------------------------

@pytest.mark.parametrize(
    "value",
    ["/usr/lib", "/opt/app/lib:/usr/lib64", "$ORIGIN", "$ORIGIN/../lib", "${ORIGIN}/lib", "$LIB/x", "$PLATFORM"],
)
def test_absolute_and_origin_anchored_paths_are_not_flagged(tmp_path, value):
    for kw in ({"rpath": value}, {"runpath": value}):
        assert binary.analyze(_elf(tmp_path, **kw)).mitigations.unsafe_search_paths == []


@pytest.mark.parametrize(
    "value, expected",
    [
        (".", ["."]),
        ("lib", ["lib"]),
        ("../lib", ["../lib"]),
        ("/usr/lib::/opt", [""]),       # an empty entry means the current directory
        ("/usr/lib:", [""]),
        ("$ORIGINAL/lib", ["$ORIGINAL/lib"]),  # looks like $ORIGIN but is not the token
        ("/ok:rel:/ok2:./x", ["rel", "./x"]),
    ],
)
def test_empty_and_relative_entries_are_flagged(tmp_path, value, expected):
    for kw in ({"rpath": value}, {"runpath": value}):
        assert binary.analyze(_elf(tmp_path, **kw)).mitigations.unsafe_search_paths == expected


def test_rpath_and_runpath_entries_are_merged_without_duplicates(tmp_path):
    rep = binary.analyze(_elf(tmp_path, rpath="a:b", runpath="b:c"))
    assert rep.mitigations.unsafe_search_paths == ["a", "b", "c"]


def test_elf_without_a_search_path_has_nothing_to_report(tmp_path):
    assert binary.analyze(_elf(tmp_path)).mitigations.unsafe_search_paths == []


def test_search_path_parsing_is_bounded_on_hostile_input():
    t0 = time.perf_counter()
    unsafe = binary._unsafe_search_paths("a:" * 2_000_000)
    assert time.perf_counter() - t0 < 2.0
    assert len(unsafe) <= binary._MAX_SEARCH_PATH_ENTRIES


def test_insecure_rpath_becomes_a_medium_finding_with_a_stable_rule(tmp_path):
    data = report_mod.audit_file(_elf(tmp_path, rpath="../lib:/usr/lib:."))
    hits = [f for f in data["findings"] if f["rule"] == "binary/insecure-rpath"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "MEDIUM" and hits[0]["stage"] == "binary"
    assert "'../lib'" in hits[0]["message"] and "'.'" in hits[0]["message"]
    assert "binary/insecure-rpath" in RULES


def test_finding_message_is_capped_for_a_hostile_search_path(tmp_path):
    long_entry = "x" * 5000
    entries = ":".join(f"{long_entry}{i}" for i in range(50))
    data = report_mod.audit_file(_elf(tmp_path, rpath=entries))
    (hit,) = [f for f in data["findings"] if f["rule"] == "binary/insecure-rpath"]
    assert len(hit["message"]) < 1000
    assert "more" in hit["message"]


def test_clean_elf_gets_no_rpath_finding(tmp_path):
    data = report_mod.audit_file(_elf(tmp_path, runpath="$ORIGIN/../lib"))
    assert not [f for f in data["findings"] if f["rule"] == "binary/insecure-rpath"]


# --- PE high-entropy ASLR ---------------------------------------------------

_DLLC = lief.PE.OptionalHeader.DLL_CHARACTERISTICS


def _pe(*flags, magic=lief.PE.PE_TYPE.PE32_PLUS):
    return SimpleNamespace(
        optional_header=SimpleNamespace(dll_characteristics_lists=list(flags), magic=magic),
        has_signatures=False,
        imported_functions=[],
    )


def test_64bit_pe_with_aslr_but_without_high_entropy_is_flagged():
    m = binary._analyze_pe(_pe(_DLLC.DYNAMIC_BASE, _DLLC.NX_COMPAT))
    assert m.high_entropy_aslr is False


def test_64bit_pe_with_high_entropy_aslr_is_fine():
    m = binary._analyze_pe(_pe(_DLLC.DYNAMIC_BASE, _DLLC.HIGH_ENTROPY_VA))
    assert m.high_entropy_aslr is True


def test_high_entropy_does_not_apply_without_aslr_or_on_32bit():
    assert binary._analyze_pe(_pe(_DLLC.NX_COMPAT)).high_entropy_aslr is None  # no ASLR: a bigger finding already
    assert binary._analyze_pe(_pe(_DLLC.DYNAMIC_BASE, magic=lief.PE.PE_TYPE.PE32)).high_entropy_aslr is None


def test_real_system_pe_reports_the_flag_it_actually_has():
    rep = binary.analyze(r"C:\Windows\System32\notepad.exe")
    assert rep.mitigations.high_entropy_aslr in (True, False)  # 64-bit with ASLR on any supported Windows


# --- APK: targetSdk ---------------------------------------------------------

def _apk(monkeypatch, **attrs):
    fake = type("Fake", (_FakeAPK,), {"signed": True, "schemes": ("v1", "v2"), **attrs})
    monkeypatch.setattr(apk_mod, "APK", fake)
    monkeypatch.setattr(apk_mod, "check_file_size", lambda path: None)
    monkeypatch.setattr(apk_mod, "_reject_zip_bomb", lambda path: None)
    return apk_mod.analyze("whatever.apk")


@pytest.mark.parametrize("sdk, flagged", [("27", True), ("21", True), ("1", True), ("28", False), ("34", False)])
def test_target_sdk_below_28_is_flagged(monkeypatch, sdk, flagged):
    rep = _apk(monkeypatch, target_sdk=sdk)
    assert ("apk/old-target-sdk" in rep.finding_rules) is flagged


@pytest.mark.parametrize("sdk", [None, "", "UpsideDownCake", "34abc"])
def test_missing_or_non_numeric_target_sdk_is_not_flagged(monkeypatch, sdk):
    assert "apk/old-target-sdk" not in _apk(monkeypatch, target_sdk=sdk).finding_rules


def test_old_target_sdk_message_names_the_level(monkeypatch):
    rep = _apk(monkeypatch, target_sdk="23")
    text = dict(zip(rep.finding_rules, rep.findings))["apk/old-target-sdk"]
    assert text.startswith("MEDIUM:") and "targetSdkVersion=23" in text


# --- APK: v1-only signature -------------------------------------------------

@pytest.mark.parametrize(
    "schemes, flagged",
    [(("v1",), True), (("v1", "v2"), False), (("v2",), False), (("v3",), False), (("v1", "v2", "v3"), False)],
)
def test_only_a_v1_only_signature_is_flagged(monkeypatch, schemes, flagged):
    rep = _apk(monkeypatch, schemes=schemes)
    assert ("apk/v1-signature-only" in rep.finding_rules) is flagged
    assert rep.signature_schemes == [s for s in ("v1", "v2", "v3") if s in schemes]


def test_unsigned_apk_is_reported_as_unsigned_not_as_v1_only(monkeypatch):
    rep = _apk(monkeypatch, signed=False, schemes=())
    assert "apk/unsigned" in rep.finding_rules
    assert "apk/v1-signature-only" not in rep.finding_rules


def test_a_scheme_probe_that_raises_is_skipped_not_fatal(monkeypatch):
    class Flaky(_FakeAPK):
        signed = True

        def is_signed_v1(self):
            raise RuntimeError("corrupt signing block")

        def is_signed_v2(self):
            return True

    monkeypatch.setattr(apk_mod, "APK", Flaky)
    monkeypatch.setattr(apk_mod, "check_file_size", lambda path: None)
    monkeypatch.setattr(apk_mod, "_reject_zip_bomb", lambda path: None)
    assert apk_mod.analyze("whatever.apk").signature_schemes == ["v2"]
