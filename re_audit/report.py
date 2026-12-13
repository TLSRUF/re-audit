"""Combine per-analyzer results into one JSON-serializable audit report."""
from __future__ import annotations

import contextlib
import dataclasses
import json
import time
from pathlib import Path
from typing import Any, Callable, Iterator

from .analyzers import binary as binary_analyzer
from .analyzers import secrets as secrets_analyzer
from .analyzers import strings_scan
from .detect import detect_type
from .limits import read_file_bounded, run_with_timeout
from .severity import message_of, severity_of

SCOPE_DISCLAIMER = (
    "This report is for static analysis of files you own or are explicitly "
    "authorized to test (your own builds, CTF targets, or an in-scope bug "
    "bounty asset). It performs no network requests and does not execute "
    "the target. Findings are heuristic candidates for manual review, not "
    "confirmed vulnerabilities."
)

# The audit pipeline, in execution order. `binary` and `apk` are mutually
# exclusive branches (file type decides); the other one is reported as
# "skipped". Kept here so progress consumers (the dashboard) share one list.
STAGES = ("detect", "read", "strings", "secrets", "binary", "apk", "summary")

# Progress callback: receives one dict per event --
#   {"stage": str, "status": "running"|"done"|"failed"|"skipped"|"finding",
#    "t": <epoch seconds>, plus "ms"/"detail"/"error"/"text" where relevant}
EventCallback = Callable[[dict], None]


def _asdict(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj):
        return dataclasses.asdict(obj)
    return obj


class _Progress:
    """Emits stage events to an optional callback.

    Progress reporting is strictly best-effort: a buggy or slow-to-fail
    callback must never be able to break (or change the result of) the
    audit itself, so every callback error is swallowed.
    """

    def __init__(self, callback: EventCallback | None) -> None:
        self._callback = callback

    def emit(self, stage: str, status: str, **extra: Any) -> None:
        if self._callback is None:
            return
        try:
            self._callback({"stage": stage, "status": status, "t": time.time(), **extra})
        except Exception:
            pass

    @contextlib.contextmanager
    def stage(self, name: str) -> Iterator[dict]:
        """Time one stage. The yielded dict collects small, structured facts
        about the result and is attached to the "done" event as `detail`."""
        detail: dict[str, Any] = {}
        started = time.perf_counter()
        self.emit(name, "running")
        try:
            yield detail
        except Exception as exc:
            self.emit(name, "failed", ms=(time.perf_counter() - started) * 1000, error=str(exc))
            raise
        self.emit(name, "done", ms=(time.perf_counter() - started) * 1000, detail=detail)


def audit_file(path: str, max_strings_sample: int = 40, on_event: EventCallback | None = None) -> dict:
    progress = _Progress(on_event)
    p = Path(path)

    with progress.stage("detect") as d:
        if not p.is_file():
            raise FileNotFoundError(f"No such file: {path}")
        file_type = detect_type(str(p))
        d["type"] = file_type

    # The file type decides which one analyzer branch runs; announce the
    # other(s) as skipped right away so progress consumers can show it.
    runs_binary = file_type in ("elf", "pe", "macho")
    runs_apk = file_type == "apk"
    if not runs_binary:
        progress.emit("binary", "skipped")
    if not runs_apk:
        progress.emit("apk", "skipped")

    with progress.stage("read") as d:
        data = read_file_bounded(str(p))
        d["size_bytes"] = len(data)

    report: dict[str, Any] = {
        "scope_disclaimer": SCOPE_DISCLAIMER,
        "path": str(p),
        "size_bytes": len(data),
        "detected_type": file_type,
        "sections": {},
        "summary_findings": [],
        "findings": [],
    }

    def record(stage: str, rule: str, text: str) -> None:
        # `summary_findings` keeps the historical "SEV: message" strings;
        # `findings` is the same list, structured, for machines (CLI gate, SARIF).
        report["summary_findings"].append(text)
        report["findings"].append(
            {"stage": stage, "rule": rule, "severity": severity_of(text), "message": message_of(text)}
        )

    def add_finding(stage: str, rule: str, text: str) -> None:
        record(stage, rule, text)
        progress.emit(stage, "finding", text=text)

    # Strings + secret scanning applies to every file type. Extract once
    # and reuse the list for both -- this used to call extract_strings() a
    # second time from scratch here (once inside strings_scan.analyze,
    # once more for the un-truncated join below), doubling extraction cost
    # and holding two full copies of the data in memory at once.
    with progress.stage("strings") as d:
        all_strings = strings_scan.extract_strings(data)
        strings_report = strings_scan.analyze_strings(all_strings, sample_size=max_strings_sample)
        d.update(
            total=strings_report.total_strings,
            urls=len(strings_report.urls),
            ips=len(strings_report.ips),
            paths=len(strings_report.paths),
            risky=len(strings_report.risky_symbols),
        )
    report["sections"]["strings"] = _asdict(strings_report)

    # summary_findings keeps its historical order (secrets first, then the
    # strings note), but the strings finding is *known* as soon as that stage
    # ends -- so announce it now and append it to the list further down.
    strings_note = None
    if strings_report.risky_symbols:
        strings_note = f"MEDIUM: references to risky functions/APIs found: {', '.join(strings_report.risky_symbols)}"
        progress.emit("strings", "finding", text=strings_note)

    joined_text = "\n".join(all_strings)
    # Regex-based scans over attacker-controlled content: wrap in a
    # wall-clock timeout as a backstop (the known ReDoS patterns found by
    # review are already fixed at the regex level, but this guards against
    # any future pattern with the same flaw rather than hanging silently).
    try:
        with progress.stage("secrets") as d:
            secret_findings = run_with_timeout(secrets_analyzer.scan_text, joined_text)
            high_entropy = run_with_timeout(secrets_analyzer.scan_high_entropy_tokens, joined_text)
            d.update(patterns=len(secret_findings), high_entropy=len(high_entropy))
    except Exception as exc:
        report["sections"]["secrets_error"] = str(exc)
        secret_findings, high_entropy = [], []
    report["sections"]["secrets"] = {
        "pattern_matches": [_asdict(f) for f in secret_findings],
        "high_entropy_tokens": [_asdict(f) for f in high_entropy[:50]],
    }
    if secret_findings:
        add_finding(
            "secrets",
            "secrets/hardcoded-secret",
            f"HIGH: {len(secret_findings)} potential hardcoded secret(s) detected (see sections.secrets).",
        )
    if strings_note:
        record("strings", "strings/risky-symbols", strings_note)

    if runs_binary:
        try:
            with progress.stage("binary") as d:
                bin_report = binary_analyzer.analyze(str(p))
                d.update(
                    format=bin_report.format,
                    arch=bin_report.arch,
                    mitigations=dataclasses.asdict(bin_report.mitigations),
                    risky_imports=len(bin_report.risky_imports),
                )
            report["sections"]["binary"] = _asdict(bin_report)
            m = bin_report.mitigations
            if m.nx is False:
                add_finding("binary", "binary/nx-disabled", "HIGH: NX/DEP disabled -- stack/heap pages are executable.")
            if m.pie_or_aslr is False:
                add_finding("binary", "binary/no-pie", "MEDIUM: no PIE/ASLR base randomization -- easier memory-corruption exploitation.")
            if m.relro == "none":
                add_finding("binary", "binary/no-relro", "MEDIUM: no RELRO -- GOT is writable, aiding GOT-overwrite exploits.")
            if m.stack_canary is False:
                add_finding("binary", "binary/no-stack-canary", "MEDIUM: no stack canary detected.")
            if m.unsafe_search_paths:
                shown = ", ".join(repr(p[:60]) for p in m.unsafe_search_paths[:5])
                more = len(m.unsafe_search_paths) - 5
                add_finding(
                    "binary",
                    "binary/insecure-rpath",
                    f"MEDIUM: RPATH/RUNPATH has empty or relative entries ({shown}{f', +{more} more' if more > 0 else ''})"
                    " -- shared libraries may be loaded from an attacker-controlled working directory.",
                )
            if m.writable_executable:
                shown = ", ".join(repr(r[:60]) for r in m.writable_executable[:5])
                more = len(m.writable_executable) - 5
                add_finding(
                    "binary",
                    "binary/writable-executable",
                    f"MEDIUM: memory mapped both writable and executable ({shown}{f', +{more} more' if more > 0 else ''})"
                    " -- injected code could run there without a separate mapping, which is what NX/DEP is meant to prevent.",
                )
            if m.text_relocations:
                add_finding(
                    "binary",
                    "binary/text-relocations",
                    "MEDIUM: ELF has text relocations (DT_TEXTREL) -- the loader has to make code pages writable"
                    " to patch them, which defeats W^X and stops the pages being shared.",
                )
            if m.safe_seh is False:
                add_finding(
                    "binary",
                    "binary/no-safeseh",
                    "MEDIUM: 32-bit PE uses structured exception handling without SafeSEH -- an overwritten"
                    " exception handler record can redirect execution.",
                )
            if bin_report.format == "Mach-O" and m.signed is False:
                add_finding(
                    "binary",
                    "binary/no-code-signature",
                    "LOW: Mach-O has no code signature -- its origin and integrity cannot be verified,"
                    " and Apple silicon will not run it.",
                )
            if m.high_entropy_aslr is False:
                add_finding(
                    "binary",
                    "binary/no-high-entropy-aslr",
                    "LOW: 64-bit PE has ASLR but not high-entropy ASLR (HIGH_ENTROPY_VA) -- the randomized base is easier to guess.",
                )
            if bin_report.risky_imports:
                add_finding(
                    "binary",
                    "binary/risky-imports",
                    f"MEDIUM: imports known memory-unsafe functions: {', '.join(bin_report.risky_imports)}",
                )
        except Exception as exc:
            report["sections"]["binary_error"] = str(exc)

    elif runs_apk:
        from .analyzers import apk as apk_analyzer
        try:
            with progress.stage("apk") as d:
                apk_report = apk_analyzer.analyze(str(p))
                d.update(
                    package=apk_report.package,
                    debuggable=apk_report.debuggable,
                    allow_backup=apk_report.allow_backup,
                    uses_cleartext_traffic=apk_report.uses_cleartext_traffic,
                    is_signed=apk_report.is_signed,
                    dangerous_permissions=len(apk_report.dangerous_permissions),
                    exported_activities=len(apk_report.exported_activities),
                    exported_services=len(apk_report.exported_services),
                    exported_receivers=len(apk_report.exported_receivers),
                    exported_providers=len(apk_report.exported_providers),
                )
            report["sections"]["apk"] = _asdict(apk_report)
            for rule, finding in zip(apk_report.finding_rules, apk_report.findings):
                add_finding("apk", rule, finding)
        except Exception as exc:
            report["sections"]["apk_error"] = str(exc)

    with progress.stage("summary") as d:
        d["findings"] = len(report["summary_findings"])

    return report


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, default=str)
