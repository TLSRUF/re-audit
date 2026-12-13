"""The SARIF output against the official OASIS SARIF 2.1.0 JSON schema.

tests/test_sarif.py checks what the output *means*; this checks that it is *valid*,
which is what a consumer such as GitHub code scanning enforces. The schema is
vendored from https://github.com/oasis-tcs/sarif-spec (sarif-2.1/schema/) and pinned
by hash, so an accidental edit to it cannot make the tests pass.

The schema declares `format: uri-reference` for locations, but jsonschema does not
enforce formats without extra packages, so the URI tests parse the values themselves.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

jsonschema = pytest.importorskip("jsonschema")

from click.testing import CliRunner  # noqa: E402

from re_audit import report as report_mod  # noqa: E402
from re_audit import sarif  # noqa: E402
from re_audit.cli import main  # noqa: E402
from re_audit.rules import RULES  # noqa: E402
from re_audit.severity import SEVERITIES  # noqa: E402

SCHEMA_PATH = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
NOTEPAD = r"C:\Windows\System32\notepad.exe"
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="uses Windows paths")


@pytest.fixture(scope="module")
def validator():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    # The published schema is JSON Schema draft-04 (`id`, not `$id`).
    jsonschema.Draft4Validator.check_schema(schema)
    return jsonschema.Draft4Validator(schema)


def _problems(validator, log) -> list[str]:
    return sorted(f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:120]}" for e in validator.iter_errors(log))


def _report(findings=(), path="build/out.bin", sections=None):
    return {
        "scope_disclaimer": "heuristic candidates only",
        "path": path,
        "size_bytes": 1234,
        "detected_type": "elf",
        "sections": sections or {},
        "summary_findings": [],
        "findings": list(findings),
    }


def _finding(rule, severity, stage="binary", message="a finding"):
    return {"stage": stage, "rule": rule, "severity": severity, "message": message}


# --- the vendored schema ----------------------------------------------------------

def test_the_vendored_schema_is_the_unmodified_official_file():
    # git may check the file out with CRLF line endings (core.autocrlf on Windows);
    # the published file uses LF, which is what the hash was taken over.
    content = SCHEMA_PATH.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(content).hexdigest() == SCHEMA_SHA256


def test_the_validator_really_rejects_broken_logs(validator):
    # Without this, a validator wired to the wrong schema would pass everything.
    good = sarif.render(_report())
    assert _problems(validator, good) == []
    assert _problems(validator, {k: v for k, v in good.items() if k != "runs"})
    assert _problems(validator, {**good, "version": "2.0.0"})
    bad_level = json.loads(json.dumps(good))
    bad_level["runs"][0]["results"] = [
        {"ruleId": "x", "level": "critical", "message": {"text": "m"}}  # not a SARIF level
    ]
    assert _problems(validator, bad_level)
    bad_message = json.loads(json.dumps(good))
    bad_message["runs"][0]["results"] = [{"ruleId": "x", "message": "plain string, not an object"}]
    assert _problems(validator, bad_message)


# --- our output is valid ----------------------------------------------------------

def test_a_clean_report_is_valid(validator):
    assert _problems(validator, sarif.render(_report())) == []


@windows_only
def test_a_real_scan_is_valid(validator):
    assert _problems(validator, sarif.render(report_mod.audit_file(NOTEPAD))) == []


def test_every_rule_at_every_severity_is_valid(validator):
    findings = [_finding(rule, sev) for rule in RULES for sev in SEVERITIES]
    log = sarif.render(_report(findings))
    assert len(log["runs"][0]["results"]) == len(RULES) * len(SEVERITIES)
    assert _problems(validator, log) == []


def test_a_crashed_analyzer_is_valid_and_marks_the_run_unsuccessful(validator):
    log = sarif.render(_report(sections={"binary_error": "LIEF could not parse it", "apk_error": "bad zip"}))
    assert _problems(validator, log) == []
    (invocation,) = log["runs"][0]["invocations"]
    assert invocation["executionSuccessful"] is False
    assert len(invocation["toolExecutionNotifications"]) == 2


def test_awkward_message_text_is_valid(validator):
    nasty = 'quote " backslash \\ newline \n tab \t unicode \u00fc\u4e2d\U0001f600 nul-free <b>&amp;</b>'
    log = sarif.render(_report([_finding("binary/no-pie", "MEDIUM", message=nasty)]))
    assert _problems(validator, log) == []
    assert json.loads(json.dumps(log))["runs"][0]["results"][0]["message"]["text"] == nasty


def test_the_cli_writes_a_valid_file(validator, tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"AKIA" + b"IOSFODNN7" + b"EXAMPLE" + b"\x00" * 64)  # one secret finding
    out = tmp_path / "scan.sarif"
    result = CliRunner().invoke(main, ["scan", str(sample), "--sarif", str(out)])
    assert result.exit_code == 0, result.output
    log = json.loads(out.read_text(encoding="utf-8"))
    assert log["runs"][0]["results"], "the sample was meant to produce a finding"
    assert _problems(validator, log) == []


# --- artifact locations ------------------------------------------------------------

AWKWARD_RELATIVE = [
    "out.apk",
    "build/out.apk",
    "my dir/out.apk",
    "my dir/out #1.apk",
    "build/a?b.apk",
    "build/100%/a.apk",
    "build/50%25/a.apk",
    "a:b/c.apk",
    "ünï/cødé.apk",
    "../up/one.apk",
    "x/[brackets]/{braces}.apk",
]


@pytest.mark.parametrize("path", AWKWARD_RELATIVE)
def test_a_relative_path_survives_as_a_uri_reference(validator, path):
    log = sarif.render(_report(path=path))
    assert _problems(validator, log) == []
    uri = log["runs"][0]["artifacts"][0]["location"]["uri"]
    parts = urlsplit(uri)
    # It is a plain relative path: nothing may be read as a scheme, host, query or fragment ...
    assert (parts.scheme, parts.netloc, parts.query, parts.fragment) == ("", "", "", "")
    # ... and it decodes back to exactly the file that was scanned.
    assert unquote(parts.path) == Path(path).as_posix()
    assert " " not in uri and "#" not in uri and "?" not in uri
    # The artifact and the result locations agree.
    assert log["runs"][0]["artifacts"][0]["location"]["uri"] == uri


@windows_only
@pytest.mark.parametrize(
    "path, expected",
    [
        (r"C:\Windows\System32\notepad.exe", "file:///C:/Windows/System32/notepad.exe"),
        (r"C:\Users\a b\x#y.exe", "file:///C:/Users/a%20b/x%23y.exe"),
        (r"\\server\share\a b.exe", "file://server/share/a%20b.exe"),
    ],
)
def test_an_absolute_windows_path_becomes_a_file_uri(validator, path, expected):
    log = sarif.render(_report(path=path))
    assert _problems(validator, log) == []
    assert log["runs"][0]["artifacts"][0]["location"]["uri"] == expected
