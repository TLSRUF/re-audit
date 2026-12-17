"""What GitHub code scanning needs from the SARIF beyond passing the schema.

The schema test (test_sarif_schema.py) says the file is well-formed. These tests
cover what a code-scanning service does with it: show remediation text on the alert
page, and recognise the same finding in the next upload instead of opening a
duplicate. Both were checked against a real upload to GitHub; see the README.
"""
import re

import pytest

from re_audit import sarif
from re_audit.rules import HELP, RULES


def _report(findings, path="build/app.apk"):
    return {
        "scope_disclaimer": "heuristic candidates only",
        "path": path,
        "size_bytes": 1234,
        "detected_type": "apk",
        "sections": {},
        "summary_findings": [],
        "findings": findings,
    }


def _f(rule, severity="MEDIUM", message="m", stage="binary"):
    return {"stage": stage, "rule": rule, "severity": severity, "message": message}


def _fingerprints(report):
    (run,) = sarif.render(report)["runs"]
    return [r["partialFingerprints"][sarif.FINGERPRINT_KEY] for r in run["results"]]


# --- remediation text -------------------------------------------------------

def test_every_rule_has_help_and_nothing_else_does():
    assert set(HELP) == set(RULES)
    for rule_id, text in HELP.items():
        assert text.strip(), rule_id
        assert text.rstrip().endswith("."), f"{rule_id}: help should be whole sentences"


@pytest.mark.parametrize("rule_id", sorted(HELP))
def test_help_uses_only_the_markdown_that_renders_everywhere(rule_id):
    text = HELP[rule_id]
    assert text.count("`") % 2 == 0, "unbalanced backtick"
    outside_code = re.sub(r"`[^`]*`", "", text)
    # Emphasis, links, headings, HTML: none of these may appear outside a code span,
    # or the markdown and plain-text forms would read differently.
    assert not re.search(r"[*_\[\]<>#\\]", outside_code), outside_code


def test_each_listed_rule_carries_help_in_both_forms():
    findings = [_f(rule_id) for rule_id in RULES]
    (run,) = sarif.render(_report(findings))["runs"]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert set(rules) == set(RULES)
    for rule_id, rule in rules.items():
        assert rule["help"]["markdown"] == HELP[rule_id]
        assert rule["help"]["text"] == HELP[rule_id].replace("`", "")
        assert "`" not in rule["help"]["text"]


def test_a_rule_without_help_text_is_still_emitted():
    # An id missing from HELP must not crash the renderer or drop the result.
    (run,) = sarif.render(_report([_f("binary/not-yet-documented")]))["runs"]
    (rule,) = run["tool"]["driver"]["rules"]
    assert rule["id"] == "binary/not-yet-documented" and "help" not in rule
    assert len(run["results"]) == 1


# --- alert identity ---------------------------------------------------------

def test_every_result_carries_a_fingerprint():
    findings = [_f("binary/no-pie"), _f("binary/no-relro"), _f("apk/unsigned", "HIGH", stage="apk")]
    (run,) = sarif.render(_report(findings))["runs"]
    for result in run["results"]:
        fp = result["partialFingerprints"][sarif.FINGERPRINT_KEY]
        assert re.fullmatch(r"[0-9a-f]{64}", fp)


def test_the_same_finding_gets_the_same_fingerprint_every_time():
    report = _report([_f("binary/no-pie"), _f("binary/no-relro")])
    assert _fingerprints(report) == _fingerprints(report)


def test_the_message_does_not_change_the_identity():
    # "3 secrets" becoming "2 secrets" is the same alert, updated: not a fix plus a new alert.
    before = _fingerprints(_report([_f("secrets/hardcoded-secret", "HIGH", "3 potential secret(s)")]))
    after = _fingerprints(_report([_f("secrets/hardcoded-secret", "HIGH", "2 potential secret(s)")]))
    assert before == after


def test_severity_and_stage_do_not_change_the_identity():
    a = _fingerprints(_report([_f("binary/no-pie", "MEDIUM", stage="binary")]))
    b = _fingerprints(_report([_f("binary/no-pie", "HIGH", stage="elsewhere")]))
    assert a == b


def test_a_different_rule_or_file_is_a_different_alert():
    base = _fingerprints(_report([_f("binary/no-pie")]))
    other_rule = _fingerprints(_report([_f("binary/no-relro")]))
    other_file = _fingerprints(_report([_f("binary/no-pie")], path="build/other.apk"))
    assert len({base[0], other_rule[0], other_file[0]}) == 3


def test_one_rule_repeated_in_a_report_gets_distinct_stable_fingerprints():
    # code scanning needs the fingerprints of one rule at one location to differ,
    # or it collapses the results into a single alert.
    report = _report([_f("apk/exported-service", message="a"), _f("apk/exported-service", message="b")])
    first = _fingerprints(report)
    assert len(set(first)) == 2
    assert first == _fingerprints(report)


def test_adding_an_unrelated_finding_does_not_shift_other_fingerprints():
    # A new finding appearing before it must not re-identify the existing one.
    alone = _fingerprints(_report([_f("binary/no-relro")]))
    with_new = _fingerprints(_report([_f("binary/no-pie"), _f("binary/no-relro")]))
    assert with_new[1] == alone[0]


def test_the_fingerprint_recipe_is_pinned():
    # Changing how the value is computed (or its key) makes code scanning treat every
    # existing alert as new: the old ones close, identical ones open. That has to be a
    # deliberate "/v2", never a side effect of a refactor, so the recipe is spelled out
    # here independently of the implementation.
    import hashlib

    assert sarif.FINGERPRINT_KEY == "reAuditFinding/v1"
    expected = hashlib.sha256(b"binary/no-pie\nbuild/app.apk\n0").hexdigest()
    assert _fingerprints(_report([_f("binary/no-pie")])) == [expected]
    expected_second = hashlib.sha256(b"apk/exported-service\nbuild/app.apk\n1").hexdigest()
    got = _fingerprints(_report([_f("apk/exported-service"), _f("apk/exported-service")]))
    assert got[1] == expected_second
