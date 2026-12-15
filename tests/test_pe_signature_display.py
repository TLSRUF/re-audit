"""A PE's `signed` field only says whether an Authenticode signature is *embedded*.

Most Windows system binaries (notepad.exe, ...) are signed through a catalog instead, so
`signed: False` must not read as "unsigned" for a PE: it is labelled "Embedded signature",
shown as a warning rather than a failure, and explained in `notes`. Mach-O keeps its
"Code signed" label and its red False, because there the signature check is conclusive.
"""
from __future__ import annotations

import glob
import io
import re

import pytest
from click.testing import CliRunner
from rich.console import Console

from re_audit import cli, html_report
from re_audit import report as report_mod
from re_audit.analyzers import binary
from re_audit.dash import state as state_mod
from tests.fixtures.macho_builder import build_macho

NOTEPAD = r"C:\Windows\System32\notepad.exe"


def _embedded_signed_pe() -> str:
    """Some System32 executable that carries its own Authenticode signature."""
    for path in sorted(glob.glob(r"C:\Windows\System32\*.exe")):
        try:
            if binary.analyze(path).mitigations.signed is True:
                return path
        except Exception:
            continue
    pytest.skip("no PE with an embedded signature on this machine")


def _macho(tmp_path, **kw) -> str:
    path = tmp_path / "t.macho"
    path.write_bytes(build_macho(**kw))
    return str(path)


def _row(page: str, label: str) -> str:
    match = re.search(rf"<tr><td>{re.escape(label)}</td><td class=\"([^\"]+)\">([^<]*)</td></tr>", page)
    assert match, f"no {label!r} row in the report"
    return f"{match.group(1)}|{match.group(2)}"


# --- the analyzer ----------------------------------------------------------------------

def test_a_catalog_signed_pe_explains_its_false():
    mit = binary.analyze(NOTEPAD).mitigations
    assert mit.signed is False
    assert any("catalog" in n and "not mean" in n for n in mit.notes)


def test_a_pe_with_an_embedded_signature_gets_no_such_note():
    mit = binary.analyze(_embedded_signed_pe()).mitigations
    assert mit.signed is True
    assert not any("catalog" in n for n in mit.notes)


def test_an_unsigned_macho_gets_no_catalog_note(tmp_path):
    mit = binary.analyze(_macho(tmp_path)).mitigations
    assert mit.signed is False
    assert not any("catalog" in n for n in mit.notes)


def test_the_json_field_is_unchanged():
    data = report_mod.audit_file(NOTEPAD)["sections"]["binary"]["mitigations"]
    assert data["signed"] is False and data["format"] == "PE"


# --- HTML report -----------------------------------------------------------------------

def test_html_labels_a_pe_false_as_a_warning_not_a_failure():
    page = html_report.render(report_mod.audit_file(NOTEPAD))
    assert _row(page, "Embedded signature") == "status-warn|False"
    assert "Code signed" not in page


def test_html_shows_an_embedded_signature_as_ok():
    table = html_report._mitigations_table({"format": "PE", "signed": True})
    assert _row(table, "Embedded signature") == "status-ok|True"


def test_html_keeps_the_macho_label_and_failure_colour(tmp_path):
    page = html_report.render(report_mod.audit_file(_macho(tmp_path)))
    assert _row(page, "Code signed") == "status-bad|False"
    assert "Embedded signature" not in page


def test_html_other_pe_failures_stay_failures():
    # only the signature row is softened; a real missing mitigation is still red
    table = html_report._mitigations_table({"format": "PE", "signed": False, "nx": False})
    assert _row(table, "NX / DEP") == "status-bad|False"


# --- dashboard -------------------------------------------------------------------------

def _check(checks, cid):
    return next(c for c in checks if c["id"] == cid)


@pytest.mark.parametrize("signed, state", [(False, "note"), (True, "ok")])
def test_dashboard_labels_a_pe_signature_check(signed, state):
    checks = state_mod.build_checks("binary", {"mitigations": {"format": "PE", "signed": signed}})
    check = _check(checks, "signed")
    assert (check["label"], check["state"]) == ("Embedded signature", state)


def test_dashboard_keeps_the_macho_label_and_failure_state():
    checks = state_mod.build_checks("binary", {"mitigations": {"format": "Mach-O", "signed": False}})
    check = _check(checks, "signed")
    assert (check["label"], check["state"]) == ("Code signed", "bad")


def test_dashboard_other_pe_failures_stay_failures():
    checks = state_mod.build_checks("binary", {"mitigations": {"format": "PE", "signed": False, "nx": False}})
    assert _check(checks, "nx")["state"] == "bad"


# --- CLI -------------------------------------------------------------------------------

def test_cli_labels_and_explains_a_catalog_signed_pe():
    out = CliRunner().invoke(cli.main, ["binary", NOTEPAD]).output
    assert "Embedded signature (PE)" in out
    assert "catalog-signed" in out
    assert "Signed " not in out


def test_cli_does_not_explain_an_embedded_signature():
    out = CliRunner().invoke(cli.main, ["binary", _embedded_signed_pe()]).output
    assert "Embedded signature (PE)" in out
    assert "catalog-signed" not in out


def test_cli_keeps_the_macho_label_without_the_pe_note(tmp_path):
    out = CliRunner().invoke(cli.main, ["binary", _macho(tmp_path)]).output
    assert "Signed" in out
    assert "Embedded signature" not in out and "catalog-signed" not in out


# --- CLI colours (the table is styled by rich markup, invisible without a terminal) -----

def _coloured_row(monkeypatch, path: str, label: str) -> str:
    buf = io.StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buf, force_terminal=True, color_system="standard", width=100))
    CliRunner().invoke(cli.main, ["binary", path])
    return next(line for line in buf.getvalue().splitlines() if label in line)


YELLOW, RED = "\x1b[33mFalse", "\x1b[31mFalse"


def test_cli_shows_a_catalog_signed_pe_in_yellow(monkeypatch):
    row = _coloured_row(monkeypatch, NOTEPAD, "Embedded signature")
    assert YELLOW in row and RED not in row


def test_cli_still_shows_an_unsigned_macho_in_red(monkeypatch, tmp_path):
    row = _coloured_row(monkeypatch, _macho(tmp_path), "Signed")
    assert RED in row and YELLOW not in row
