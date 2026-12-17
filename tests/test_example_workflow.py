"""examples/github-code-scanning.yml is documentation people copy verbatim.

A copied workflow that silently stops working (a renamed flag, a gate that skips the
upload, a missing permission) fails in someone else's repository, not here. These tests
read the file as data and check the properties that matter, and check its commands
against the real CLI. They cannot run the workflow; that was done once against GitHub
(see the README).
"""
import re
import shlex
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from re_audit.cli import main

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "github-code-scanning.yml"


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def steps(workflow):
    (job,) = workflow["jobs"].values()
    return job["steps"]


def _step(steps, needle):
    (hit,) = [s for s in steps if needle in s.get("run", "") or needle in s.get("uses", "")]
    return hit


def test_the_file_is_a_workflow_with_one_job():
    wf = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    assert wf["name"] == "re-audit"
    assert len(wf["jobs"]) == 1
    # YAML 1.1 reads the bare key `on` as the boolean True.
    assert (wf.get("on") or wf.get(True)), "no trigger"


def test_permissions_are_the_minimum_needed(workflow):
    assert workflow["permissions"] == {"contents": "read"}
    (job,) = workflow["jobs"].values()
    assert job["permissions"] == {"contents": "read", "security-events": "write"}


def test_the_scan_command_only_uses_flags_the_cli_has(steps):
    command = shlex.split(_step(steps, "re-audit scan")["run"])
    assert command[:2] == ["re-audit", "scan"]
    flags = [t for t in command if t.startswith("--")]
    assert {"--sarif", "--fail-on"} <= set(flags)
    help_text = CliRunner().invoke(main, ["scan", "--help"]).output
    for flag in flags:
        assert flag in help_text, flag
    # the severity given to the gate must be one the gate accepts
    severity = command[command.index("--fail-on") + 1]
    assert severity in {"critical", "high", "medium", "low", "info"}


def test_the_upload_reads_the_file_the_scan_writes(steps):
    scan = shlex.split(_step(steps, "re-audit scan")["run"])
    written = scan[scan.index("--sarif") + 1]
    upload = _step(steps, "upload-sarif")
    assert upload["with"]["sarif_file"] == written
    assert re.search(rf"hashFiles\('{re.escape(written)}'\)", upload["if"])


def test_a_failed_gate_does_not_skip_the_upload(steps):
    names = [s.get("name", s.get("uses")) for s in steps]
    scan, upload = _step(steps, "re-audit scan"), _step(steps, "upload-sarif")
    assert steps.index(scan) < steps.index(upload), names
    # without always() GitHub skips every step after the failed one, which is the moment
    # the findings are wanted
    assert "always()" in upload["if"]


def test_fork_pull_requests_skip_the_upload_that_could_only_fail(steps):
    assert "head.repo.fork" in _step(steps, "upload-sarif")["if"]


def test_the_action_is_pinned_to_a_major_version(steps):
    assert re.fullmatch(r"github/codeql-action/upload-sarif@v\d+", _step(steps, "upload-sarif")["uses"])
