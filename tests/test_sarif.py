"""SARIF output, rule ids, and the APK findings they cover.

The APK rules are exercised with a stand-in for androguard's APK object, because
the real-APK test is opt-in (RE_AUDIT_TEST_APK) and CI has no APK fixture.
"""
import json

import pytest
from click.testing import CliRunner

import re_audit.report as report_mod
from re_audit import sarif
from re_audit.analyzers import apk as apk_mod
from re_audit.cli import main
from re_audit.rules import RULES

NOTEPAD = r"C:\Windows\System32\notepad.exe"


def _report(findings, path="app/build/out.apk", sections=None):
    return {
        "scope_disclaimer": "heuristic candidates only",
        "path": path,
        "size_bytes": 1234,
        "detected_type": "apk",
        "sections": sections or {},
        "summary_findings": [],
        "findings": findings,
    }


def _f(stage, rule, severity, message="m"):
    return {"stage": stage, "rule": rule, "severity": severity, "message": message}


# --- rules ------------------------------------------------------------------

def test_every_rule_has_a_description_and_a_namespaced_id():
    for rule_id, text in RULES.items():
        assert text.strip()
        assert rule_id.split("/")[0] in {"secrets", "strings", "binary", "apk"}


# --- SARIF structure --------------------------------------------------------

def test_sarif_has_the_required_2_1_0_skeleton():
    log = sarif.render(_report([_f("apk", "apk/unsigned", "HIGH", "APK does not appear to be signed.")]))
    assert log["version"] == "2.1.0"
    assert log["$schema"].endswith("sarif-2.1.0.json")
    (run,) = log["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "re-audit" and driver["version"]
    (result,) = run["results"]
    assert result["ruleId"] == "apk/unsigned"
    assert driver["rules"][result["ruleIndex"]]["id"] == "apk/unsigned"
    assert result["message"]["text"] == "APK does not appear to be signed."
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/build/out.apk"
    json.dumps(log)


@pytest.mark.parametrize(
    "severity, level, score",
    [("CRITICAL", "error", "9.5"), ("HIGH", "error", "8.0"), ("MEDIUM", "warning", "5.0"),
     ("LOW", "note", "3.0"), ("INFO", "note", None)],
)
def test_severity_maps_to_level_and_security_severity(severity, level, score):
    log = sarif.render(_report([_f("binary", "binary/no-pie", severity)]))
    run = log["runs"][0]
    assert run["results"][0]["level"] == level
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["defaultConfiguration"]["level"] == level
    assert rule["properties"].get("security-severity") == score


def test_rules_are_listed_once_in_first_seen_order():
    findings = [
        _f("apk", "apk/exported-service", "MEDIUM"),
        _f("apk", "apk/unsigned", "HIGH"),
        _f("apk", "apk/exported-service", "MEDIUM", "again"),
    ]
    run = sarif.render(_report(findings))["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["apk/exported-service", "apk/unsigned"]
    assert [r["ruleIndex"] for r in run["results"]] == [0, 1, 0]


def test_absolute_paths_become_file_uris_and_relative_ones_stay_relative():
    absolute = sarif.render(_report([], path=NOTEPAD))["runs"][0]["artifacts"][0]["location"]["uri"]
    assert absolute == "file:///C:/Windows/System32/notepad.exe"
    relative = sarif.render(_report([], path="dist\\app.exe"))["runs"][0]["artifacts"][0]["location"]["uri"]
    assert relative == "dist/app.exe"


def test_a_crashed_analyzer_is_reported_not_hidden_behind_zero_results():
    log = sarif.render(_report([], sections={"binary_error": "LIEF could not parse it"}))
    (inv,) = log["runs"][0]["invocations"]
    assert log["runs"][0]["results"] == []
    assert inv["executionSuccessful"] is False
    assert "binary" in inv["toolExecutionNotifications"][0]["message"]["text"]
    assert sarif.render(_report([]))["runs"][0]["invocations"][0]["executionSuccessful"] is True


# --- the pipeline emits rule ids that SARIF can use -------------------------

def test_real_scan_findings_carry_known_rule_ids():
    data = report_mod.audit_file(NOTEPAD)
    for f in data["findings"]:
        assert f["rule"] in RULES
    log = sarif.render(data)
    assert len(log["runs"][0]["results"]) == len(data["findings"])


def test_cli_writes_a_sarif_file(tmp_path):
    out = tmp_path / "scan.sarif"
    result = CliRunner().invoke(main, ["scan", NOTEPAD, "--sarif", str(out)])
    assert result.exit_code == 0
    log = json.loads(out.read_text(encoding="utf-8"))
    assert log["version"] == "2.1.0"
    assert log["runs"][0]["tool"]["driver"]["name"] == "re-audit"


# --- APK rule ids, via a stand-in for androguard's APK ----------------------

class _FakeAPK:
    """Every risky setting on at once, and unsigned. (v1-only needs a signature,
    so it has its own stand-in below.)"""

    signed = False
    schemes: tuple = ()
    target_sdk = "21"

    def __init__(self, path):
        pass

    def get_attribute_value(self, tag, attr, name=None):
        if tag == "application":
            return {"debuggable": "true", "allowBackup": None, "usesCleartextTraffic": "true"}.get(attr)
        return "true" if attr == "exported" else None

    def get_permissions(self):
        return ["android.permission.READ_SMS", "android.permission.INTERNET"]

    def get_activities(self): return ["A"]
    def get_services(self): return ["S"]
    def get_receivers(self): return ["R"]
    def get_providers(self): return ["P"]
    def get_intent_filters(self, tag, name): return []
    def is_signed(self): return self.signed
    def is_signed_v1(self): return "v1" in self.schemes
    def is_signed_v2(self): return "v2" in self.schemes
    def is_signed_v3(self): return "v3" in self.schemes
    def get_signature_names(self): return []
    def get_package(self): return "com.example"
    def get_androidversion_name(self): return "1.0"
    def get_min_sdk_version(self): return "21"
    def get_target_sdk_version(self): return self.target_sdk


class _FakeV1OnlyAPK(_FakeAPK):
    signed = True
    schemes = ("v1",)


def _analyze_with(monkeypatch, fake_cls):
    monkeypatch.setattr(apk_mod, "APK", fake_cls)
    return apk_mod.analyze("whatever.apk")


def test_apk_findings_and_rule_ids_stay_in_step(monkeypatch):
    monkeypatch.setattr(apk_mod, "APK", _FakeAPK)
    monkeypatch.setattr(apk_mod, "check_file_size", lambda path: None)
    monkeypatch.setattr(apk_mod, "_reject_zip_bomb", lambda path: None)

    rep = apk_mod.analyze("whatever.apk")
    v1 = _analyze_with(monkeypatch, _FakeV1OnlyAPK)

    for r in (rep, v1):
        assert len(r.finding_rules) == len(r.findings)
    # Between them, the two stand-ins fire every APK rule.
    assert set(rep.finding_rules) | set(v1.finding_rules) == {k for k in RULES if k.startswith("apk/")}
    assert "apk/v1-signature-only" in v1.finding_rules and "apk/unsigned" not in v1.finding_rules
    assert "apk/unsigned" in rep.finding_rules and "apk/v1-signature-only" not in rep.finding_rules
    by_rule = dict(zip(rep.finding_rules, rep.findings))
    assert by_rule["apk/debuggable"].startswith("CRITICAL:")
    assert by_rule["apk/exported-provider"].startswith("HIGH:")
    assert by_rule["apk/sensitive-permissions"].startswith("INFO:")


def test_apk_rules_survive_into_the_report_and_sarif(monkeypatch, tmp_path):
    monkeypatch.setattr(apk_mod, "APK", _FakeAPK)
    monkeypatch.setattr(apk_mod, "check_file_size", lambda path: None)
    monkeypatch.setattr(apk_mod, "_reject_zip_bomb", lambda path: None)
    monkeypatch.setattr(report_mod, "detect_type", lambda path: "apk")
    target = tmp_path / "fake.apk"
    target.write_bytes(b"PK")  # content is never parsed: APK and detect_type are stubbed

    data = report_mod.audit_file(str(target))

    assert {f["rule"] for f in data["findings"] if f["stage"] == "apk"} == {
        k for k in RULES if k.startswith("apk/") and k != "apk/v1-signature-only"
    }
    results = sarif.render(data)["runs"][0]["results"]
    assert {r["ruleId"] for r in results if r["properties"]["stage"] == "apk"} >= {"apk/debuggable", "apk/unsigned"}
