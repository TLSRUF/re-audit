"""Extract printable strings from any file and flag interesting ones.

Pure-Python reimplementation of `strings` (so it works without the binutils
`strings` binary being installed) plus simple classification of URLs,
IPs, file paths, and suspicious API/function names.

What the report *prints* is masked: a credential embedded in a URL
(`https://user:pw@host`) or a value matching one of the secret patterns is
replaced by `<redacted: <kind>>`. The extraction and the secret scan itself still
see the raw strings; only the values that end up in the report are masked.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .secrets import SECRET_PATTERNS

MIN_LEN = 4

_ASCII_RUN = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LEN)
# UTF-16LE strings are common in Windows PE binaries (wide-char literals).
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LEN)

URL_RE = re.compile(r"https?://[^\s'\"<>]+")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WINDOWS_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s'\"<>]+")
UNIX_PATH_RE = re.compile(r"/(?:etc|home|usr|var|tmp|root)/[^\s'\"<>]+")

# Dangerous / commonly-misused function and API names worth flagging when
# seen as literal strings (import names, log strings, debug symbols left in).
RISKY_SYMBOLS = {
    "strcpy", "strcat", "sprintf", "gets", "system", "exec", "popen",
    "memcpy", "alloca", "vsprintf", "scanf", "ShellExecute", "WinExec",
    "CreateProcess", "LoadLibrary", "VirtualAlloc", "mprotect", "ptrace",
    "eval(", "pickle.loads", "yaml.load(", "subprocess.call", "os.system",
    "Runtime.exec", "ProcessBuilder", "md5", "sha1", "ECB", "DES",
}

# A string longer than this is neither scanned nor shown, only its length is.
# Cutting it instead would let a secret that straddles the cut print half of
# itself, and the scan below is only meant to run over short strings.
MAX_SHOWN_CHARS = 8192

# scheme://userinfo@ -- group 1 is the user, group 2 the password (None when
# there is no colon). Every class excludes the characters that delimit it, so
# nothing can be matched two ways and the scan stays linear.
_URL_USERINFO = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{1,19}://([^\s/@:'\"<>]*)(?::([^\s/@'\"<>]*))?@")
# A user name alone (`ssh://git@host`) is not a secret; a long opaque one is a token.
_TOKEN_USERINFO_MIN = 20

# The connection-string pattern matches the whole URL, host included. The
# userinfo rule above hides just the password and keeps the host readable, so
# that one is left to it.
_MASKED_PATTERNS = [(label, rx) for label, rx in SECRET_PATTERNS if label != "Hardcoded DB connection string"]


@dataclass
class StringsReport:
    total_strings: int
    urls: list[str]
    ips: list[str]
    paths: list[str]
    risky_symbols: list[str]
    sample: list[str]
    # How many of the values listed above had something hidden (or were omitted).
    masked: int = 0


def extract_strings(data: bytes, min_len: int = MIN_LEN) -> list[str]:
    out: list[str] = []
    for m in _ASCII_RUN.finditer(data):
        out.append(m.group(0).decode("ascii", errors="ignore"))
    for m in _UTF16_RUN.finditer(data):
        try:
            out.append(m.group(0).decode("utf-16-le", errors="ignore"))
        except UnicodeDecodeError:
            continue
    return out


def _sensitive_spans(s: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    for label, rx in _MASKED_PATTERNS:
        spans.extend((m.start(), m.end(), label) for m in rx.finditer(s))
    for m in _URL_USERINFO.finditer(s):
        if m.group(2):
            spans.append((*m.span(2), "URL credentials"))
        if len(m.group(1)) >= _TOKEN_USERINFO_MIN:
            spans.append((*m.span(1), "URL credentials"))
    return spans


def mask_sensitive(s: str) -> tuple[str, bool]:
    """`s` as it may be printed, and whether anything was hidden.

    Overlapping or touching sensitive regions are merged first, so one secret
    that two patterns both recognise is hidden once, and no fragment of it is
    left between the two."""
    if len(s) > MAX_SHOWN_CHARS:
        return f"<{len(s)} characters omitted>", True
    merged: list[list] = []
    for start, end, label in sorted(_sensitive_spans(s)):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end, label])
    if not merged:
        return s, False
    parts: list[str] = []
    pos = 0
    for start, end, label in merged:
        parts.append(s[pos:start])
        parts.append(f"<redacted: {label}>")
        pos = end
    parts.append(s[pos:])
    return "".join(parts), True


def analyze_strings(strings: list[str], sample_size: int = 40) -> StringsReport:
    """Build a StringsReport from an already-extracted strings list.

    Split out from analyze() so callers who also need the full strings
    list for other analysis (e.g. report.py's secrets scan) can call
    extract_strings() once and reuse it here, instead of re-running the
    (regex-based, so non-trivial on a large file) extraction a second time.
    """
    joined = "\n".join(strings)

    urls = sorted(set(URL_RE.findall(joined)))
    ips = sorted(set(IP_RE.findall(joined)))
    paths = sorted(set(WINDOWS_PATH_RE.findall(joined)) | set(UNIX_PATH_RE.findall(joined)))

    risky = sorted({sym for s in strings for sym in RISKY_SYMBOLS if sym in s})

    masked = 0

    def shown(values: list[str], *, is_set: bool) -> list[str]:
        # Mask only what is going to be printed (a few hundred values at most).
        # URLs and paths are sets, so drop the duplicates masking creates: two
        # URLs that differ only in their password are the same URL once the
        # password is gone. The sample is "the first N strings" and stays as is.
        nonlocal masked
        out = []
        for value in values:
            text, hidden = mask_sensitive(value)
            masked += hidden
            out.append(text)
        return list(dict.fromkeys(out)) if is_set else out

    return StringsReport(
        total_strings=len(strings),
        urls=shown(urls[:200], is_set=True),
        ips=ips[:200],
        paths=shown(paths[:200], is_set=True),
        risky_symbols=risky,
        sample=shown(strings[:sample_size], is_set=False),
        masked=masked,
    )


def analyze(data: bytes, sample_size: int = 40) -> StringsReport:
    return analyze_strings(extract_strings(data), sample_size=sample_size)
