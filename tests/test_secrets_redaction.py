"""A finding's `context` must never print a secret in clear.

`match` was always redacted ("AKIA...MPLE"), but `context` -- the text around
the match -- included the match itself, so the report, the HTML report and the
MCP `full_audit` response all carried the unredacted secret. These tests cover
not just the finding's own match but secrets that sit in its context window.

Secret-shaped test values are assembled from parts so that this file does not
itself trip secret scanners.
"""
import json
import time
from dataclasses import asdict

import pytest

import re_audit.report as report_mod
from re_audit.analyzers import secrets

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
TOKEN = "Xk9Qw2Lm8Zp4Rt7Vb3Nc6Hd1Sf5Jg0Ae8"


def _middle(secret: str) -> str:
    """What redaction hides: everything but the first and last four characters."""
    return secret[4:-4]


def _assert_no_leak(findings, *secret_values):
    assert findings, "expected findings to check"
    blob = json.dumps([asdict(f) for f in findings])
    for secret in secret_values:
        assert secret not in blob
        assert _middle(secret) not in blob


def test_own_match_is_not_in_the_context():
    findings = secrets.scan_text(f'aws_secret = "{AWS}" # end')
    _assert_no_leak(findings, AWS)
    (f,) = [f for f in findings if f.label == "AWS Access Key ID"]
    assert f.match == "AKIA...MPLE"


def test_context_still_shows_the_surroundings():
    (f,) = secrets.scan_text(f'before aws_secret = "{AWS}" after')
    assert "aws_secret" in f.context and "after" in f.context
    assert f.context == 'before aws_secret = "AKIA...MPLE" after'


def test_a_neighbouring_secret_inside_the_window_is_masked_too():
    findings = secrets.scan_text(f"{AWS} , {GH}")
    assert {f.label for f in findings} >= {"AWS Access Key ID", "GitHub Token"}
    _assert_no_leak(findings, AWS, GH)


def test_overlapping_matches_do_not_unmask_each_other():
    # The generic api_key pattern and the GitHub-token pattern match overlapping text.
    findings = secrets.scan_text(f'api_key = "{GH}"')
    assert len({f.label for f in findings}) >= 2
    _assert_no_leak(findings, GH)


def test_a_window_that_starts_inside_a_longer_match_stays_masked():
    long_value = "Zq9" * 40
    findings = secrets.scan_text(f'password = "{long_value[:60]}{GH}{long_value[60:]}"')
    assert len(findings) >= 2
    _assert_no_leak(findings, GH, long_value)
    blob = json.dumps([asdict(f) for f in findings])
    assert long_value[10:30] not in blob  # no readable stretch of the surrounding value either


def test_redact_span_agrees_with_redact():
    text = "xx" + AWS + "yy"
    for start, end in ((2, 2 + len(AWS)), (0, 3), (5, 9), (2, 10), (2, 11)):
        assert secrets._redact_span(text, start, end) == secrets._redact(text[start:end])


def test_high_entropy_context_masks_the_token_and_its_neighbours():
    other = "Pw3Rk7Tn1Vm5Yc9Hb2Gd8Fs4Jx6Lq0Ze"
    findings = secrets.scan_high_entropy_tokens(f"a={TOKEN} b={other} done")
    assert len(findings) == 2
    _assert_no_leak(findings, TOKEN, other)
    assert "done" in findings[1].context


def test_clean_text_still_yields_nothing():
    assert secrets.scan_text("nothing here, just words and 12345") == []
    assert secrets.scan_high_entropy_tokens("nothing here, just words and 12345") == []


def test_masking_scales_on_dense_input():
    # 20k adjacent matches, and a 1 MB value with many secrets inside it, must not go quadratic.
    dense = (AWS + " ") * 20_000
    t0 = time.perf_counter()
    findings = secrets.scan_text(dense)
    assert time.perf_counter() - t0 < 10.0
    assert len(findings) == 20_000
    assert AWS not in findings[10_000].context

    huge = 'password = "' + (GH + "z") * 25_000 + '"'
    t0 = time.perf_counter()
    secrets.scan_text(huge)
    assert time.perf_counter() - t0 < 10.0


def test_full_audit_report_has_no_secret_in_the_secrets_section(tmp_path):
    target = tmp_path / "blob.bin"
    target.write_bytes(b"\x00" * 16 + f'config: aws_secret = "{AWS}" token {GH}\x00'.encode())
    data = report_mod.audit_file(str(target))
    section = json.dumps(data["sections"]["secrets"])
    assert data["sections"]["secrets"]["pattern_matches"]
    assert AWS not in section and GH not in section
    assert _middle(AWS) not in section and _middle(GH) not in section


@pytest.mark.parametrize("n", [0, 1, 7, 8])
def test_matches_up_to_eight_characters_are_fully_starred(n):
    assert secrets._redact_span("x" * 20, 0, n) == "*" * n


def test_nine_characters_is_the_first_length_that_shows_its_ends():
    assert secrets._redact_span("abcdefghi" + "x" * 11, 0, 9) == "abcd...fghi"
