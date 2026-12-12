"""Hardcoded secret / credential pattern detection.

Scans text (decoded strings from a binary, source file, or config) for
patterns that commonly indicate leaked secrets. This is heuristic and will
produce false positives -- it flags candidates for human review, it does
not confirm a secret is real or exploitable.
"""
from __future__ import annotations

import bisect
import math
import re
from dataclasses import dataclass, field

# (label, compiled regex)
SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("AWS Secret Key (heuristic)", re.compile(r"(?i)aws(.{0,20})?secret(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,255}")),
    ("Generic Bearer Token", re.compile(r"(?i)bearer\s+[a-zA-Z0-9\-_.=]{20,}")),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    ("Generic password assignment", re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"][^'\"\s]{4,}['\"]")),
    ("Generic API key assignment", re.compile(r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[=:]\s*['\"][^'\"\s]{8,}['\"]")),
    # The first character class excludes ':' so it can't also match the
    # literal that terminates it -- without that exclusion, two adjacent
    # unbounded classes sharing a boundary character cause O(n^2)
    # backtracking on a crafted no-'@' input (e.g. "mysql://" + ":" * n).
    # See tests/test_secrets.py's ReDoS regression test.
    ("Hardcoded DB connection string", re.compile(r"(?i)(mysql|postgres|postgresql|mongodb)://[^\s'\":]+:[^\s'\"@]+@[^\s'\"]+")),
    ("Slack Webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
    # Provider-prefixed tokens. Each is a distinctive literal prefix plus ONE
    # bounded character class, so there is nothing to backtrack over (see the
    # ReDoS notes above). The lookbehind rejects a prefix glued to a longer word
    # ("task_live_..." contains "sk_live_") while still allowing "KEY_sk_live_...".
    ("Stripe Live Key", re.compile(r"(?<![A-Za-z0-9])[rs]k_live_[0-9a-zA-Z]{24,99}")),
    ("GitHub Fine-grained Token", re.compile(r"github_pat_[A-Za-z0-9_]{60,255}")),
    ("SendGrid API Key", re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}")),
    ("npm Access Token", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}")),
    ("Anthropic API Key", re.compile(r"sk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_-]{60,255}")),
]


@dataclass
class SecretFinding:
    label: str
    match: str
    context: str
    offset: int
    entropy: float = 0.0


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _redact(match: str) -> str:
    if len(match) <= 8:
        return "*" * len(match)
    return match[:4] + "..." + match[-4:]


def _redact_span(text: str, start: int, end: int) -> str:
    """`_redact(text[start:end])` without copying the span (a match can be huge)."""
    n = end - start
    if n <= 8:
        return "*" * n
    return text[start:start + 4] + "..." + text[end - 4:end]


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Union of overlapping or touching spans, sorted by start."""
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(a, b) for a, b in merged]


def _masked_context(text: str, regions: list[tuple[int, int]], starts: list[int], lo: int, hi: int) -> str:
    """`text[lo:hi]` with every secret region that touches the window replaced
    by its redaction. The window around one finding routinely contains the
    next secret (or the rest of this one), so masking only the finding's own
    match would still print those in clear."""
    parts: list[str] = []
    pos = lo
    i = max(bisect.bisect_right(starts, lo) - 1, 0)  # a region may begin before the window
    while i < len(regions) and regions[i][0] < hi:
        r_start, r_end = regions[i]
        i += 1
        if r_end <= lo:
            continue
        if r_start > pos:
            parts.append(text[pos:r_start])
        parts.append(_redact_span(text, r_start, r_end))
        pos = max(pos, r_end)
        if pos >= hi:
            break
    if pos < hi:
        parts.append(text[pos:hi])
    return "".join(parts).replace("\n", " ")


def scan_text(text: str, context_window: int = 24) -> list[SecretFinding]:
    """Scan a text blob for secret-like patterns. Returns redacted findings."""
    hits: list[tuple[int, int, str]] = []
    for label, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            hits.append((m.start(), m.end(), label))

    # Contexts are built only after every match is known, so that none of them
    # can print another finding's secret.
    regions = _merge_spans([(s, e) for s, e, _ in hits])
    starts = [r[0] for r in regions]
    findings: list[SecretFinding] = []
    for s, e, label in hits:
        lo, hi = max(0, s - context_window), min(len(text), e + context_window)
        findings.append(
            SecretFinding(
                label=label,
                match=_redact_span(text, s, e),
                context=_masked_context(text, regions, starts, lo, hi),
                offset=s,
                entropy=round(_shannon_entropy(text[s:e]), 2),
            )
        )
    return findings


_HAS_DIGIT = re.compile(r"\d")


def _looks_like_camel_case_identifier(token: str) -> bool:
    """True for tokens shaped like "WaitForSingleObjectEx" or
    "K32GetModuleFileNameExW": 2+ "words", each an uppercase letter
    followed by lowercase/digits, or a run of digits. Real secrets
    (base64, hex, API keys) essentially never look like this.

    This used to be the regex r"^(?:[A-Z][a-z0-9]*|[0-9]+){2,}$". That
    pattern has two alternatives that can both consume digits, so on a
    token like "A" + "1"*27 + "+" (which fails the overall match, since
    '+' isn't in either branch's alphabet), the engine explores
    exponentially many ways to split the digit run between iterations
    before giving up -- a ~50-byte crafted string hangs for minutes.
    Since re-audit's job is scanning attacker-controlled file content,
    that's a real, trivially-triggerable DoS, not a theoretical one (see
    tests/test_secrets.py's ReDoS regression test). This linear scan
    matches the same shape with no backtracking.
    """
    i, n, words = 0, len(token), 0
    while i < n:
        c = token[i]
        if c.isupper():
            i += 1
            while i < n and (token[i].islower() or token[i].isdigit()):
                i += 1
        elif c.isdigit():
            while i < n and token[i].isdigit():
                i += 1
        else:
            return False
        words += 1
    return words >= 2


def scan_high_entropy_tokens(text: str, min_len: int = 24, threshold: float = 4.3) -> list[SecretFinding]:
    """Flag long high-entropy tokens (base64/hex-looking blobs) that regex might miss.

    Requires at least one digit (real secrets are essentially never
    pure-alphabetic) and excludes CamelCase-identifier-shaped tokens, which
    cuts out the dominant false-positive source: long API/function names
    extracted from binaries (e.g. "WaitForSingleObjectEx").
    """
    hits: list[tuple[int, int, float]] = []
    for m in re.finditer(r"[A-Za-z0-9+/_=\-]{%d,}" % min_len, text):
        token = m.group(0)
        if not _HAS_DIGIT.search(token):
            continue
        if _looks_like_camel_case_identifier(token):
            continue
        ent = _shannon_entropy(token)
        if ent >= threshold:
            hits.append((m.start(), m.end(), ent))

    # As in scan_text: mask every flagged token in every window, not just the
    # finding's own, or a neighbouring token is printed in clear.
    regions = _merge_spans([(s, e) for s, e, _ in hits])
    starts = [r[0] for r in regions]
    findings: list[SecretFinding] = []
    for s, e, ent in hits:
        findings.append(
            SecretFinding(
                label="High-entropy token (possible secret)",
                match=_redact_span(text, s, e),
                context=_masked_context(text, regions, starts, max(0, s - 16), min(len(text), e + 16)),
                offset=s,
                entropy=round(ent, 2),
            )
        )
    return findings
