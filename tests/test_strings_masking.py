"""The `strings` section must not print credentials that sit in the file.

The secret scanner has always masked what it found; the strings listing (urls,
paths and the first strings of the file) used to print the same values verbatim.
Secret-shaped values below are assembled from parts so this file does not
itself look like a leaked credential to a scanner.
"""
from __future__ import annotations

import json
import time

import pytest
from click.testing import CliRunner

from re_audit import cli, html_report, mcp_server
from re_audit import report as report_mod
from re_audit.analyzers import strings_scan

AWS_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"
GH_TOKEN = "gh" + "p_" + "A1b2C3d4" * 5
PASSWORD = "hunter2" + "-Tr0ub4dor"


def _scan(*strs: str) -> strings_scan.StringsReport:
    """Run the analyzer over `strs` as the separate printable runs of a file."""
    return strings_scan.analyze("\x00".join(strs).encode())


def _everything(rep: strings_scan.StringsReport) -> str:
    return json.dumps(rep.__dict__)


# --- URL credentials ---------------------------------------------------------

def test_url_password_is_masked_but_user_and_host_stay():
    rep = _scan(f"https://admin:{PASSWORD}@example.com/login")
    assert rep.urls == ["https://admin:<redacted: URL credentials>@example.com/login"]
    assert PASSWORD not in _everything(rep)


def test_url_inside_a_longer_string_is_masked_in_the_sample_too():
    rep = _scan(f"connect to http://svc:{PASSWORD}@10.0.0.5:8080/api now")
    assert rep.sample == ["connect to http://svc:<redacted: URL credentials>@10.0.0.5:8080/api now"]


@pytest.mark.parametrize("scheme", ["postgres", "mysql", "mongodb", "redis", "ftp", "amqp", "ssh"])
def test_any_scheme_is_masked_not_just_http(scheme):
    rep = _scan(f"{scheme}://app:{PASSWORD}@db.internal:5432/prod")
    assert PASSWORD not in _everything(rep)
    assert "db.internal:5432/prod" in rep.sample[0]  # the host stays readable


def test_a_long_opaque_user_name_is_treated_as_a_token():
    token = "Zk3Qw9Lm2Xv7Bn4Rt8Yp"  # 20 chars, no password
    rep = _scan(f"https://{token}@github.com/org/repo")
    assert token not in _everything(rep)
    assert "github.com/org/repo" in rep.urls[0]


def test_token_as_user_with_a_throwaway_password_hides_both():
    token = "Zk3Qw9Lm2Xv7Bn4Rt8Yp"
    rep = _scan(f"https://{token}:x-oauth-basic@github.com/org/repo")
    text = _everything(rep)
    assert token not in text and "x-oauth-basic" not in text
    assert "github.com/org/repo" in rep.urls[0]


@pytest.mark.parametrize(
    "text",
    [
        "ssh://git@github.com/org/repo",          # a user name alone is not a secret
        "ftp://anonymous:@ftp.example.com/pub",   # empty password
        "https://example.com/img@2x.png",         # '@' after the path
        "https://example.com:8080/a",             # a port, not a password
        "mailto:someone@example.com",             # no '//'
        "git@github.com:org/repo.git",            # scp-style, no scheme
    ],
)
def test_things_that_only_look_like_credentials_are_left_alone(text):
    rep = _scan(text)
    assert rep.sample == [text]
    assert rep.masked == 0


# --- known secret formats ----------------------------------------------------

def test_a_known_token_format_is_masked_in_the_sample():
    rep = _scan(f"key={AWS_KEY} region=us-east-1")
    assert AWS_KEY not in _everything(rep)
    assert rep.sample == ["key=<redacted: AWS Access Key ID> region=us-east-1"]


def test_a_known_token_inside_a_url_path_is_masked():
    rep = _scan(f"https://api.example.com/v1/{GH_TOKEN}/repos")
    assert GH_TOKEN not in _everything(rep)
    assert "api.example.com/v1/" in rep.urls[0]


def test_overlapping_matches_leave_no_fragment_behind():
    # The token is recognised twice (as a GitHub token and as URL userinfo) and
    # the password after it a third time. Hiding the pieces separately would leave
    # a seam; they must be merged into one hidden region.
    rep = _scan(f"https://{GH_TOKEN}:{PASSWORD}@github.com/org/repo")
    text = _everything(rep)
    for window in range(0, len(GH_TOKEN) - 8, 4):
        assert GH_TOKEN[window:window + 8] not in text
    assert PASSWORD not in text
    assert "github.com/org/repo" in rep.urls[0]


def test_a_secret_nested_inside_a_longer_match_leaves_no_tail():
    # The bearer-token match covers the AWS key *and* the characters after it.
    # Hiding the inner match on its own would resume printing at its end, i.e.
    # in the middle of the outer one.
    tail = "zQ9mT4vB7nK2xW5cR8"
    rep = _scan(f"Authorization: Bearer {AWS_KEY}{tail}")
    text = _everything(rep)
    assert AWS_KEY not in text
    assert tail not in text


# --- nothing else changes ----------------------------------------------------

def test_ordinary_strings_are_untouched():
    strs = ["This program cannot be run in DOS mode", "http://example.com/a/b?c=d", "C:\\Windows\\System32\\x.dll"]
    rep = _scan(*strs)
    assert rep.sample == strs
    assert rep.urls == ["http://example.com/a/b?c=d"]
    assert rep.paths == ["C:\\Windows\\System32\\x.dll"]
    assert rep.masked == 0


def test_the_sample_keeps_duplicates_and_order():
    rep = _scan("alpha one", "beta two", "alpha one")
    assert rep.sample == ["alpha one", "beta two", "alpha one"]


def test_urls_that_differ_only_in_password_collapse_to_one():
    rep = _scan("http://u:aaaaaaaa@h/x", "http://u:bbbbbbbb@h/x", "http://u:cccccccc@h/x")
    assert rep.urls == ["http://u:<redacted: URL credentials>@h/x"]


def test_masked_counts_the_printed_values_that_were_hidden():
    # One string holding a credential URL is printed twice (sample and urls).
    assert _scan(f"http://u:{PASSWORD}@h/x").masked == 2
    assert _scan("http://example.com/x").masked == 0


# --- very long strings --------------------------------------------------------

def test_a_string_over_the_limit_is_omitted_not_cut():
    n = strings_scan.MAX_SHOWN_CHARS + 1
    rep = _scan("A" * n)
    assert rep.sample == [f"<{n} characters omitted>"]
    assert rep.masked == 1


def test_a_string_at_the_limit_is_shown_whole():
    s = "A" * strings_scan.MAX_SHOWN_CHARS
    rep = _scan(s)
    assert rep.sample == [s]
    assert rep.masked == 0


def test_a_secret_straddling_the_limit_cannot_leak_half_of_itself():
    # Cut at the limit this would print the first half of the token.
    s = "x" * (strings_scan.MAX_SHOWN_CHARS - 20) + GH_TOKEN + "tail"
    rep = _scan(s)
    assert GH_TOKEN[:10] not in _everything(rep)


def test_an_overlong_url_is_omitted_too():
    rep = _scan("http://example.com/" + "a" * (strings_scan.MAX_SHOWN_CHARS + 10))
    assert len(rep.urls) == 1 and rep.urls[0].endswith("characters omitted>")


# --- cost ---------------------------------------------------------------------

@pytest.mark.parametrize(
    "hostile",
    [
        "a://" * 2000,
        "http://" + ":" * 8000,
        "http://" + "a" * 8000,
        "http://" + "a:" * 4000,
        "http://x:" + "@" * 8000,
        "x" * 19 + "://" + "b" * 8000,
        ("http://u:p@" * 700),
    ],
)
def test_masking_is_linear_on_hostile_input(hostile):
    started = time.perf_counter()
    _scan(hostile)
    assert time.perf_counter() - started < 2.0


def test_many_long_strings_stay_cheap():
    # 40 sample strings plus 200 urls and 200 paths, all at the limit.
    base = "z" * (strings_scan.MAX_SHOWN_CHARS - 40)
    strs = [f"{base}{i:04d}" for i in range(40)]
    strs += [f"http://h{i}.example/{'p' * 200}" for i in range(200)]
    strs += [f"/etc/{i}/{'q' * 200}" for i in range(200)]
    started = time.perf_counter()
    _scan(*strs)
    assert time.perf_counter() - started < 5.0


# --- the whole pipeline -------------------------------------------------------

def _audit(tmp_path, *strs):
    f = tmp_path / "sample.bin"
    f.write_bytes(b"\x00".join(s.encode() for s in strs) + b"\x00")
    return report_mod.audit_file(str(f))


def test_audit_report_contains_no_raw_credential_anywhere(tmp_path):
    data = _audit(tmp_path, f"https://deploy:{PASSWORD}@git.example.com/org/app.git")
    blob = json.dumps(data)
    assert PASSWORD not in blob
    assert "git.example.com/org/app.git" in blob


def test_audit_report_hides_a_db_connection_password_everywhere(tmp_path):
    # Here the secret scanner also fires; its match/context were masked already
    # and the strings section now agrees with it.
    data = _audit(tmp_path, f"postgres://app:{PASSWORD}@db.internal:5432/prod")
    assert PASSWORD not in json.dumps(data)
    assert data["sections"]["secrets"]["pattern_matches"]  # still detected


def test_detection_is_unaffected_by_masking(tmp_path):
    data = _audit(tmp_path, f"aws_key {AWS_KEY}")
    assert data["findings"] and any(f["rule"] == "secrets/hardcoded-secret" for f in data["findings"])
    assert AWS_KEY not in json.dumps(data)


def test_mcp_scan_strings_returns_masked_values(tmp_path):
    f = tmp_path / "s.bin"
    f.write_bytes(f"https://u:{PASSWORD}@h.example/x".encode())
    out = mcp_server.scan_strings(str(f))
    assert PASSWORD not in json.dumps(out)
    assert out["masked"] == 2


def test_cli_strings_command_masks_and_says_so(tmp_path):
    f = tmp_path / "s.bin"
    f.write_bytes(f"https://u:{PASSWORD}@h.example/x".encode())
    result = CliRunner().invoke(cli.main, ["strings", str(f)])
    assert result.exit_code == 0
    assert PASSWORD not in result.output
    assert "h.example/x" in result.output
    assert "masked" in result.output


def test_html_report_mentions_masking_only_when_it_happened(tmp_path):
    hidden = html_report.render(_audit(tmp_path, f"https://u:{PASSWORD}@h.example/x"))
    assert PASSWORD not in hidden
    assert "masked" in hidden
    clean = html_report.render(_audit(tmp_path, "https://example.com/x"))
    assert "masked" not in clean
