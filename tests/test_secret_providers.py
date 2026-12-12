"""Provider-prefixed secret patterns: Stripe live keys, GitHub fine-grained
tokens, SendGrid keys, npm tokens, Anthropic keys.

Values are assembled from parts so this file does not itself trip secret
scanners (including GitHub push protection). They are made up, not real.
"""
import time

import pytest

from re_audit.analyzers import secrets

CASES = {
    "Stripe Live Key": "sk_" + "live_" + "Ab3dE5fG7hJ9kL1mN3pQ5rS7",
    "GitHub Fine-grained Token": "github_" + "pat_" + "11ABCDEFG0" + "_" + "Ab3dE5fG7h" * 6,
    "SendGrid API Key": "SG" + "." + "Ab3dE5fG7hJ9kL1mN3pQ5r" + "." + "Ab3dE5fG7h" * 4 + "Ab3",
    "npm Access Token": "npm" + "_" + "Ab3dE5fG7h" * 3 + "Ab3dE5",
    "Anthropic API Key": "sk-" + "ant-" + "api03-" + "Ab3dE5fG7h-_" * 6,
}


def _labels(text):
    return {f.label for f in secrets.scan_text(text)}


@pytest.mark.parametrize("label", sorted(CASES))
def test_provider_token_is_detected_and_redacted(label):
    token = CASES[label]
    findings = [f for f in secrets.scan_text(f'KEY="{token}"') if f.label == label]
    assert len(findings) == 1
    (f,) = findings
    assert f.match == token[:4] + "..." + token[-4:]
    assert token not in f.context  # and not anywhere in the finding
    assert token[4:-4] not in f.context


@pytest.mark.parametrize("label", sorted(CASES))
def test_token_is_found_in_surrounding_text_and_after_an_underscore(label):
    token = CASES[label]
    assert label in _labels(f"prefix text {token} suffix text")
    assert label in _labels(f"STRIPE_KEY={token}")
    assert label in _labels(f"MY_{token}")  # underscore before the prefix is not a word boundary here


@pytest.mark.parametrize(
    "near_miss",
    [
        "sk_" + "test_" + "Ab3dE5fG7hJ9kL1mN3pQ5rS7",        # Stripe test key, not a live secret
        "sk_" + "live_" + "Ab3dE5fG7hJ9kL1mN3pQ5r",           # one character short
        "task_" + "live_" + "Ab3dE5fG7hJ9kL1mN3pQ5rS7",       # "sk_live_" glued to a longer word
        "npm" + "_" + "Ab3dE5fG7h" * 3 + "Ab3dE",             # 35 characters, one short
        "SG" + "." + "Ab3dE5fG7hJ9kL1mN3pQ5r" + "." + "short",
        "github_" + "pat_" + "short",
        "sk-" + "ant-" + "api03-" + "tooshort",
    ],
)
def test_near_misses_are_not_flagged(near_miss):
    flagged = _labels(f"value {near_miss} end") & set(CASES)
    assert not flagged, flagged


def test_each_token_is_attributed_to_exactly_its_own_pattern():
    # No provider pattern may fire on another provider's token.
    for label, token in CASES.items():
        assert _labels(token) & set(CASES) == {label}


def test_patterns_are_linear_on_adversarial_input():
    hostile = [
        "sk_live_" * 200_000,
        "SG." * 500_000,
        "github_pat_" + "a" * 2_000_000,
        "npm_" * 500_000,
        "sk-ant-" + "a" * 2_000_000,
        ("sk_" + "live_" + "a" * 5000 + " ") * 500,
    ]
    for text in hostile:
        t0 = time.perf_counter()
        secrets.scan_text(text)
        assert time.perf_counter() - t0 < 10.0, text[:20]


def test_no_new_false_positive_on_a_real_binary():
    # notepad.exe's strings must not trip any provider pattern.
    from re_audit import report

    data = report.audit_file(r"C:\Windows\System32\notepad.exe")
    labels = {m["label"] for m in data["sections"]["secrets"]["pattern_matches"]}
    assert not labels & set(CASES)
