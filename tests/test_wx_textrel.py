"""Writable+executable memory (ELF load segments, PE sections) and ELF text relocations."""
from __future__ import annotations

import struct
from types import SimpleNamespace

import lief
import pytest

from re_audit import report as report_mod
from re_audit.analyzers import binary
from re_audit.rules import RULES
from tests.fixtures.elf_builder import PF_R, PF_W, PF_X, build_elf_with_layout

NOTEPAD = r"C:\Windows\System32\notepad.exe"
RX, RW, RWX = PF_R | PF_X, PF_R | PF_W, PF_R | PF_W | PF_X
NX_STACK = PF_R | PF_W  # a non-executable GNU_STACK, so NX itself is not in play


def _elf(tmp_path, **kw):
    path = tmp_path / "t.elf"
    path.write_bytes(build_elf_with_layout(**kw))
    return str(path)


def _mitigations(tmp_path, **kw):
    return binary.analyze(_elf(tmp_path, **kw)).mitigations


def _rules(path):
    return {f["rule"]: f for f in report_mod.audit_file(path)["findings"]}


# --- ELF: writable + executable load segments --------------------------------

def test_a_normal_layout_is_clean(tmp_path):
    m = _mitigations(tmp_path)  # R+X text, R+W data
    assert m.writable_executable == []


def test_a_single_rwx_load_segment_is_reported(tmp_path):
    m = _mitigations(tmp_path, load_flags=(RWX,))
    assert m.writable_executable == ["LOAD@0x1000"]


def test_only_the_offending_segments_are_reported(tmp_path):
    m = _mitigations(tmp_path, load_flags=(RX, RWX, RW, RWX))
    assert len(m.writable_executable) == 2
    assert len(set(m.writable_executable)) == 2  # distinct segments, distinct addresses


@pytest.mark.parametrize("flags", [(RX,), (RW,), (RX, RW), (PF_R,), (PF_W,), (PF_X,)])
def test_no_single_permission_alone_counts(tmp_path, flags):
    assert _mitigations(tmp_path, load_flags=flags).writable_executable == []


def test_an_executable_stack_is_the_nx_checks_finding_not_this_ones(tmp_path):
    path = _elf(tmp_path, gnu_stack_flags=RWX)
    m = binary.analyze(path).mitigations
    assert m.writable_executable == []
    rules = _rules(path)
    assert "binary/nx-disabled" in rules
    assert "binary/writable-executable" not in rules


def test_the_scan_over_segments_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(binary, "_MAX_REGIONS_SCANNED", 2)
    m = _mitigations(tmp_path, load_flags=(RWX, RWX, RWX, RWX))
    assert len(m.writable_executable) == 2


def test_the_list_kept_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(binary, "_MAX_REGIONS_KEPT", 3)
    m = _mitigations(tmp_path, load_flags=(RWX,) * 8)
    assert len(m.writable_executable) == 3


# --- ELF: text relocations ----------------------------------------------------

def test_a_clean_elf_has_no_text_relocations(tmp_path):
    assert _mitigations(tmp_path).text_relocations is False


@pytest.mark.parametrize("kw", [{"textrel_tag": True}, {"df_textrel": True}, {"textrel_tag": True, "df_textrel": True}])
def test_either_marker_means_text_relocations(tmp_path, kw):
    assert _mitigations(tmp_path, **kw).text_relocations is True


# --- findings -----------------------------------------------------------------

def test_the_findings_fire_with_their_rule_ids_and_severity(tmp_path):
    rules = _rules(_elf(tmp_path, load_flags=(RWX, RW), gnu_stack_flags=NX_STACK, textrel_tag=True))
    assert rules["binary/writable-executable"]["severity"] == "MEDIUM"
    assert rules["binary/text-relocations"]["severity"] == "MEDIUM"
    assert "LOAD@0x" in rules["binary/writable-executable"]["message"]


def test_a_clean_elf_raises_neither_finding(tmp_path):
    rules = _rules(_elf(tmp_path, gnu_stack_flags=NX_STACK))
    assert "binary/writable-executable" not in rules
    assert "binary/text-relocations" not in rules


def test_both_rule_ids_are_registered():
    assert {"binary/writable-executable", "binary/text-relocations"} <= set(RULES)


def test_the_message_stays_short_however_many_regions(tmp_path):
    rules = _rules(_elf(tmp_path, load_flags=(RWX,) * 30, gnu_stack_flags=NX_STACK))
    msg = rules["binary/writable-executable"]["message"]
    assert "+25 more" in msg
    assert len(msg) < 600


# --- PE -----------------------------------------------------------------------

_C = lief.PE.Section.CHARACTERISTICS


def _section(name, *flags):
    return SimpleNamespace(name=name, characteristics_lists=list(flags))


def _pe(*sections):
    return SimpleNamespace(
        optional_header=SimpleNamespace(dll_characteristics_lists=[], magic=lief.PE.PE_TYPE.PE32_PLUS),
        has_signatures=False,
        imported_functions=[],
        has_configuration=False,
        sections=list(sections),
    )


def test_pe_sections_that_are_writable_and_executable_are_reported():
    m = binary._analyze_pe(_pe(
        _section(".text", _C.CNT_CODE, _C.MEM_EXECUTE, _C.MEM_READ),
        _section(".data", _C.MEM_READ, _C.MEM_WRITE),
        _section("UPX1", _C.CNT_CODE, _C.MEM_EXECUTE, _C.MEM_READ, _C.MEM_WRITE),
    ))
    assert m.writable_executable == ["UPX1"]


@pytest.mark.parametrize("flags", [(_C.MEM_EXECUTE,), (_C.MEM_WRITE,), (_C.MEM_READ,), (_C.MEM_EXECUTE, _C.MEM_READ)])
def test_a_pe_section_needs_both_permissions(flags):
    assert binary._analyze_pe(_pe(_section(".x", *flags))).writable_executable == []


def test_a_coff_long_name_is_resolved_and_bounded():
    flags = (_C.MEM_WRITE, _C.MEM_EXECUTE)
    long_name = SimpleNamespace(name="/4", characteristics_lists=list(flags), coff_string=SimpleNamespace(string=".autoload_text"))
    huge = SimpleNamespace(name="/9", characteristics_lists=list(flags), coff_string=SimpleNamespace(string="x" * 5000))
    assert binary._analyze_pe(_pe(long_name, huge)).writable_executable == [".autoload_text", "x" * 60]


def test_pe_does_not_report_elf_only_text_relocations():
    assert binary._analyze_pe(_pe()).text_relocations is None


def test_a_pe_with_unreadable_sections_says_so_and_still_reports():
    broken = _pe()
    del broken.sections
    m = binary._analyze_pe(broken)
    assert m.writable_executable == []
    assert any("section permissions" in n for n in m.notes)


# --- PE: the real file, untouched and with one section's permissions patched ---

def test_real_notepad_has_no_writable_executable_section():
    assert binary.analyze(NOTEPAD).mitigations.writable_executable == []
    rules = _rules(NOTEPAD)
    assert "binary/writable-executable" not in rules
    assert "binary/text-relocations" not in rules  # ELF-only: unknown (None) on a PE must not fire


def _notepad_with_section_flags(tmp_path, section: bytes, add: int) -> str:
    data = bytearray(open(NOTEPAD, "rb").read())
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    n_sections = struct.unpack_from("<H", data, pe + 6)[0]
    table = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
    for i in range(n_sections):
        at = table + i * 40
        if bytes(data[at:at + 8]).rstrip(b"\x00") == section:
            flags = struct.unpack_from("<I", data, at + 36)[0]
            struct.pack_into("<I", data, at + 36, flags | add)
            out = tmp_path / "patched.exe"
            out.write_bytes(bytes(data))
            return str(out)
    pytest.skip(f"no {section!r} section in this notepad.exe")


def test_a_real_pe_with_a_section_made_writable_and_executable_is_flagged(tmp_path):
    # .rdata is read-only data; OR in MEM_WRITE (0x80000000) and MEM_EXECUTE (0x20000000).
    path = _notepad_with_section_flags(tmp_path, b".rdata", 0xA0000000)
    assert binary.analyze(path).mitigations.writable_executable == [".rdata"]
    finding = _rules(path)["binary/writable-executable"]
    assert finding["severity"] == "MEDIUM" and "'.rdata'" in finding["message"]
