"""Run state for the browser dashboard.

A RunState is fed the progress events from `report.audit_file(on_event=...)`
and turns them into one small JSON document the dashboard page renders.

Everything that originated in the *scanned file* (package names, risky-symbol
names, exception text, ...) is attacker-controlled by definition -- this tool
exists to open hostile files. So every string that reaches the page goes
through `clean()` first (control / format / bidi characters stripped, length
capped), and the state deliberately never carries matched secret values.
"""
from __future__ import annotations

import os
import secrets
import threading
import time
import unicodedata
from typing import Any

from ..report import STAGES, audit_file
from ..severity import SEVERITIES, severity_of

MAX_FINDINGS = 200

_LABELS = {
    "detect": "detect",
    "read": "read",
    "strings": "strings",
    "secrets": "secrets",
    "binary": "binary",
    "apk": "apk",
    "summary": "summary",
}


def clean(value: Any, limit: int = 160) -> str:
    """Make a string from untrusted input safe to render: drop every Unicode
    control/format/surrogate/private-use character (this also removes bidi
    overrides that could visually spoof text) and cap the length."""
    # Bound the work first: an exception message built from a hostile file
    # can be arbitrarily long and we only ever keep `limit` characters.
    text = str(value)[: limit * 4]
    text = "".join(" " if ch in "\t\n\r\x0b\x0c" else ch for ch in text)
    text = "".join(ch for ch in text if unicodedata.category(ch)[0] != "C")
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _int(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def _check(cid: str, label: str, state: str, value: str) -> dict:
    # state: ok = fine / bad = problem / note = worth a look / na = not applicable
    return {"id": cid, "label": label, "state": state, "value": value}


def _tri(value: Any) -> tuple[str, str]:
    """Classify a mitigation value the same way html_report does."""
    if value in (True, "full"):
        return "ok", str(value).lower() if isinstance(value, str) else "yes"
    if value in (False, "none"):
        return "bad", str(value).lower() if isinstance(value, str) else "no"
    return "note", clean(value, 24)


def _count_check(cid: str, label: str, n: int, hit_state: str) -> dict:
    return _check(cid, label, hit_state if n else "ok" if hit_state == "bad" else "na", str(n))


def build_checks(stage: str, detail: dict) -> list[dict]:
    """Map a stage's raw result facts to the satellite dots drawn around it."""
    d = detail if isinstance(detail, dict) else {}
    if stage == "strings":
        return [
            _count_check("urls", "URLs", _int(d.get("urls")), "note"),
            _count_check("ips", "IP addresses", _int(d.get("ips")), "note"),
            _count_check("paths", "Paths", _int(d.get("paths")), "note"),
            _count_check("risky", "Risky symbols", _int(d.get("risky")), "bad"),
        ]
    if stage == "secrets":
        return [
            _count_check("patterns", "Secret patterns", _int(d.get("patterns")), "bad"),
            _count_check("entropy", "High-entropy tokens", _int(d.get("high_entropy")), "note"),
        ]
    if stage == "binary":
        mits = d.get("mitigations") if isinstance(d.get("mitigations"), dict) else {}
        labels = [
            ("nx", "NX / DEP"), ("pie_or_aslr", "PIE / ASLR"), ("relro", "RELRO"),
            ("stack_canary", "Stack canary"), ("cfg", "Control Flow Guard"),
            ("safe_seh", "SafeSEH"), ("signed", "Code signed"), ("stripped", "Symbols stripped"),
        ]
        out = []
        for key, label in labels:
            if mits.get(key) is None:
                continue
            state, shown = _tri(mits[key])
            if key == "signed" and mits.get("format") == "PE":
                # Only an embedded signature is read, and catalog-signed files have none: not a defect.
                label, state = "Embedded signature", "note" if state == "bad" else state
            out.append(_check(key, label, state, shown))
        out.append(_count_check("risky_imports", "Risky imports", _int(d.get("risky_imports")), "bad"))
        return out
    if stage == "apk":
        cleartext = d.get("uses_cleartext_traffic")
        return [
            _check("debuggable", "debuggable", "bad" if d.get("debuggable") else "ok", "yes" if d.get("debuggable") else "no"),
            _check("backup", "allowBackup", "bad" if d.get("allow_backup") else "ok", "yes" if d.get("allow_backup") else "no"),
            _check("cleartext", "usesCleartextTraffic", "na" if cleartext is None else "bad" if cleartext else "ok",
                   "unset" if cleartext is None else "yes" if cleartext else "no"),
            _check("signed", "Signed", "ok" if d.get("is_signed") else "bad", "yes" if d.get("is_signed") else "no"),
            _count_check("perms", "Sensitive permissions", _int(d.get("dangerous_permissions")), "note"),
            _count_check("activities", "Exported activities", _int(d.get("exported_activities")), "note"),
            _count_check("services", "Exported services", _int(d.get("exported_services")), "bad"),
            _count_check("receivers", "Exported receivers", _int(d.get("exported_receivers")), "bad"),
            _count_check("providers", "Exported providers", _int(d.get("exported_providers")), "bad"),
        ]
    return []


def build_note(stage: str, detail: dict) -> str:
    """One short line shown under the node."""
    d = detail if isinstance(detail, dict) else {}
    if stage == "detect":
        return clean(d.get("type", ""), 16)
    if stage == "read":
        return _human_size(_int(d.get("size_bytes")))
    if stage == "strings":
        return f"{_int(d.get('total')):,} strings"
    if stage == "secrets":
        return f"{_int(d.get('patterns'))} matches"
    if stage == "binary":
        # LIEF reports the architecture as an enum repr ("MACHINE_TYPES.AMD64").
        arch = str(d.get("arch") or "").rsplit(".", 1)[-1]
        return clean(" ".join(x for x in (d.get("format"), arch) if x), 28)
    if stage == "apk":
        return clean(d.get("package", ""), 34)
    if stage == "summary":
        n = _int(d.get("findings"))
        return f"{n} finding{'' if n == 1 else 's'}"
    return ""


class RunState:
    """Thread-safe state of one audit run (written by the audit thread,
    read by HTTP handler threads)."""

    def __init__(self, target_path: str) -> None:
        self.token = secrets.token_urlsafe(12)
        self._lock = threading.Lock()
        self._target_path = clean(os.path.abspath(target_path), 400)
        self._target = clean(os.path.basename(target_path) or target_path, 80)
        self._started = time.time()
        self._ended: float | None = None
        self._status = "running"
        self._error: str | None = None
        self._type = ""
        self._size: int | None = None
        self._findings: list[dict] = []
        self._stages: dict[str, dict] = {
            sid: {"id": sid, "label": _LABELS[sid], "status": "pending", "t0": None,
                  "ms": None, "note": "", "checks": [], "error": None}
            for sid in STAGES
        }

    # -- writers ---------------------------------------------------------
    def on_event(self, ev: dict) -> None:
        """Callback for `audit_file(on_event=...)`."""
        if not isinstance(ev, dict):
            return
        stage = self._stages.get(ev.get("stage"))
        if stage is None:
            return
        status = ev.get("status")
        t = float(ev.get("t") or time.time())
        with self._lock:
            if status == "running":
                stage.update(status="running", t0=t)
            elif status == "skipped":
                stage.update(status="skipped", t0=t)
            elif status == "done":
                detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
                ms = float(ev.get("ms") or 0.0)
                stage.update(status="done", ms=ms, t0=stage["t0"] if stage["t0"] is not None else t - ms / 1000,
                             note=build_note(ev["stage"], detail), checks=build_checks(ev["stage"], detail))
                if ev["stage"] == "detect":
                    self._type = clean(detail.get("type", ""), 16)
                elif ev["stage"] == "read":
                    self._size = _int(detail.get("size_bytes"))
            elif status == "failed":
                ms = float(ev.get("ms") or 0.0)
                stage.update(status="failed", ms=ms, t0=stage["t0"] if stage["t0"] is not None else t - ms / 1000,
                             error=clean(ev.get("error", "error"), 200))
            elif status == "finding" and len(self._findings) < MAX_FINDINGS:
                text = clean(ev.get("text", ""), 240)
                self._findings.append({"stage": ev["stage"], "sev": severity_of(text), "text": text, "t": t})

    def audit(self, path: str, **kwargs: Any) -> dict:
        """Run `audit_file(path)` with this state recording its progress.
        Errors propagate unchanged (after the run is marked failed)."""
        try:
            report = audit_file(path, on_event=self.on_event, **kwargs)
        except BaseException as exc:
            self.fail(exc)
            raise
        self.finish()
        return report

    def finish(self) -> None:
        with self._lock:
            self._close("done", None)

    def fail(self, exc: BaseException) -> None:
        with self._lock:
            self._close("failed", clean(exc, 240) or exc.__class__.__name__)

    def _close(self, status: str, error: str | None) -> None:
        if self._ended is not None:
            return
        self._ended = time.time()
        self._status = status
        self._error = error
        # Anything that never started (the run aborted early) is shown as skipped.
        for stage in self._stages.values():
            if stage["status"] == "pending":
                stage.update(status="skipped", t0=self._ended)

    # -- reader ----------------------------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            now = time.time()
            by_sev = {s: 0 for s in SEVERITIES}
            for f in self._findings:
                by_sev[f["sev"]] += 1
            stages = [dict(s, checks=[dict(c) for c in s["checks"]]) for s in self._stages.values()]
            end = self._ended if self._ended is not None else now
            return {
                "run": self.token[:6],
                "target": self._target,
                "target_path": self._target_path,
                "status": self._status,
                "error": self._error,
                "type": self._type,
                "size_bytes": self._size,
                "started": self._started,
                "ended": self._ended,
                "updated": now,
                "duration_ms": (end - self._started) * 1000,
                "stages": stages,
                "findings": [dict(f) for f in self._findings],
                "totals": {
                    "findings": len(self._findings),
                    "by_sev": by_sev,
                    "failed": sum(1 for s in stages if s["status"] == "failed"),
                },
            }
