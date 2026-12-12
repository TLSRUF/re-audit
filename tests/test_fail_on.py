"""`re-audit scan --fail-on` and the shared severity helpers.

The gate is tested against injected reports, not a real binary: what notepad.exe
happens to be flagged for differs between Windows builds, and a gate test must
not depend on that.
"""
import json

import pytest
from click.testing import CliRunner

import re_audit.report as report_mod
from re_audit.cli import main
from re_audit.severity import SEVERITIES, at_least, message_of, severity_of

NOTEPAD = r"C:\Windows\System32\notepad.exe"


def _runner() -> CliRunner:
    try:  # click < 8.2 mixes stderr into stdout unless asked not to
        return CliRunner(mix_stderr=False)
    except TypeError:
        return CliRunner()


def _fake_report(*severities: str, sections: dict | None = None) -> dict:
    findings = [{"stage": "binary", "severity": s, "message": f"{s} thing"} for s in severities]
    return {
        "scope_disclaimer": "test",
        "path": "fake.bin",
        "size_bytes": 1,
        "detected_type": "elf",
        "sections": sections or {},
        "summary_findings": [f"{f['severity']}: {f['message']}" for f in findings],
        "findings": findings,
    }


def _scan(monkeypatch, tmp_path, report: dict, *args: str):
    monkeypatch.setattr(report_mod, "audit_file", lambda path, **kw: report)
    target = tmp_path / "x.bin"
    target.write_bytes(b"\x00")
    return _runner().invoke(main, ["scan", str(target), *args])


# --- severity helpers -------------------------------------------------------

def test_severity_of_and_message_of_parse_the_prefix():
    assert severity_of("HIGH: NX disabled") == "HIGH"
    assert severity_of("medium: lower case") == "MEDIUM"
    assert severity_of("no prefix at all") == "INFO"
    assert severity_of("WARNING: unknown word") == "INFO"
    assert message_of("HIGH: NX disabled") == "NX disabled"
    assert message_of("WARNING: unknown word") == "WARNING: unknown word"
    assert message_of("HIGH: a: b") == "a: b"


def test_at_least_ranks_critical_above_info():
    assert [s for s in SEVERITIES if at_least(s, "medium")] == ["CRITICAL", "HIGH", "MEDIUM"]
    assert at_least("HIGH", "HIGH") and not at_least("LOW", "HIGH")


# --- structured findings in the real report ---------------------------------

def test_report_findings_mirror_summary_findings():
    data = report_mod.audit_file(NOTEPAD)
    assert len(data["findings"]) == len(data["summary_findings"])
    for structured, text in zip(data["findings"], data["summary_findings"]):
        assert structured["severity"] == severity_of(text)
        assert structured["message"] == message_of(text)
        assert structured["stage"] in report_mod.STAGES
    json.dumps(data)  # must stay JSON-serializable for --json / MCP


# --- the CLI gate -----------------------------------------------------------

def test_gate_trips_at_threshold_with_exit_3(monkeypatch, tmp_path):
    result = _scan(monkeypatch, tmp_path, _fake_report("MEDIUM"), "--fail-on", "medium")
    assert result.exit_code == 3
    assert "Gate failed" in result.stderr


def test_gate_passes_below_threshold(monkeypatch, tmp_path):
    result = _scan(monkeypatch, tmp_path, _fake_report("MEDIUM", "LOW"), "--fail-on", "high")
    assert result.exit_code == 0
    assert "Gate" not in result.stderr


def test_gate_threshold_is_case_insensitive_and_inclusive_upwards(monkeypatch, tmp_path):
    result = _scan(monkeypatch, tmp_path, _fake_report("CRITICAL"), "--fail-on", "HIGH")
    assert result.exit_code == 3


def test_no_fail_on_never_changes_the_exit_code(monkeypatch, tmp_path):
    result = _scan(monkeypatch, tmp_path, _fake_report("CRITICAL", "HIGH"))
    assert result.exit_code == 0


def test_gate_cannot_pass_a_scan_whose_analyzer_failed(monkeypatch, tmp_path):
    broken = _fake_report(sections={"binary_error": "LIEF could not parse it"})
    result = _scan(monkeypatch, tmp_path, broken, "--fail-on", "low")
    assert result.exit_code == 1
    assert "binary_error" in result.stderr


def test_findings_outrank_incomplete_analysis(monkeypatch, tmp_path):
    report = _fake_report("HIGH", sections={"secrets_error": "timed out"})
    assert _scan(monkeypatch, tmp_path, report, "--fail-on", "high").exit_code == 3


def test_json_stdout_stays_clean_when_the_gate_trips(monkeypatch, tmp_path):
    result = _scan(monkeypatch, tmp_path, _fake_report("HIGH"), "--json", "--fail-on", "high")
    assert result.exit_code == 3
    assert json.loads(result.stdout)["findings"][0]["severity"] == "HIGH"


def test_unknown_threshold_is_a_usage_error(monkeypatch, tmp_path):
    result = _scan(monkeypatch, tmp_path, _fake_report(), "--fail-on", "urgent")
    assert result.exit_code == 2  # click's own usage-error code, distinct from the gate's 3


def test_real_scan_with_gate_above_anything_produced_exits_zero():
    # CRITICAL comes only from the APK `debuggable` check, so a PE scan must pass on any build.
    result = _runner().invoke(main, ["scan", NOTEPAD, "--fail-on", "critical"])
    assert result.exit_code == 0
