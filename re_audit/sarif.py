"""Render an audit report (from report.audit_file) as a SARIF 2.1.0 log.

SARIF is the interchange format that code-scanning tools ingest. Every finding
here is about the scanned file as a whole, so each result's only location is
that file (no line or region), and the results are heuristic candidates for
human review, like everything else re-audit reports.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import __version__
from .rules import HELP, RULES

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/TLSRUF/re-audit"

_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
# GitHub code scanning ranks alerts by this 0-10 score (>=9 critical, 7-8.9 high,
# 4-6.9 medium, <4 low). INFO gets none: it is not a vulnerability signal.
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.0", "LOW": "3.0"}

# Key under which each result's identity is published. Code scanning matches a
# result in one upload to the same alert in the next by (rule, location, these
# fingerprints); the "/v1" is the version of how the value below is computed, so
# changing that computation means a new key rather than silently re-opening alerts.
FINGERPRINT_KEY = "reAuditFinding/v1"


def _fingerprint(rule_id: str, uri: str, occurrence: int) -> str:
    """Identity of one finding: which check, on which file, which of its repeats.

    The message is left out on purpose. It carries counts and lists ("3 potential
    secrets", "exported: A, B") that change between scans of the same file, and
    that must update the existing alert rather than close it and open a new one."""
    return hashlib.sha256(f"{rule_id}\n{uri}\n{occurrence}".encode("utf-8")).hexdigest()


def _plain(markdown: str) -> str:
    """HELP is written with backticks only, so dropping them gives the plain text."""
    return markdown.replace("`", "")


def _artifact_uri(path: str) -> str:
    """Relative paths stay relative (so a CI checkout can resolve them);
    absolute ones become file: URIs.

    The value is a URI reference, so both are percent-encoded: left as is, the "#"
    in "out #1.apk" would start a fragment and the "?" in "a?b.apk" a query, and
    the consumer would look for a different file."""
    p = Path(path)
    return p.as_uri() if p.is_absolute() else quote(p.as_posix())


def render(report: dict) -> dict:
    """The SARIF log (a JSON-serializable dict) for one audit report."""
    uri = _artifact_uri(report["path"])
    location = {"physicalLocation": {"artifactLocation": {"uri": uri}}}

    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    seen: dict[str, int] = {}

    for f in report.get("findings", []):
        rule_id, severity = f["rule"], f["severity"]
        if rule_id not in rule_index:
            rule: dict[str, Any] = {
                "id": rule_id,
                "shortDescription": {"text": RULES.get(rule_id, rule_id)},
                "defaultConfiguration": {"level": _LEVEL[severity]},
                "properties": {"tags": ["security"]},
            }
            if severity in _SECURITY_SEVERITY:
                rule["properties"]["security-severity"] = _SECURITY_SEVERITY[severity]
            if rule_id in HELP:
                rule["help"] = {"text": _plain(HELP[rule_id]), "markdown": HELP[rule_id]}
            rule_index[rule_id] = len(rules)
            rules.append(rule)
        occurrence = seen.get(rule_id, 0)
        seen[rule_id] = occurrence + 1
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rule_index[rule_id],
                "level": _LEVEL[severity],
                "message": {"text": f["message"]},
                "locations": [location],
                "partialFingerprints": {FINGERPRINT_KEY: _fingerprint(rule_id, uri, occurrence)},
                "properties": {"stage": f["stage"], "severity": severity},
            }
        )

    # A stage that crashed means the results above may be incomplete; say so
    # rather than letting an empty result list read as "clean".
    errors = sorted(k for k in report.get("sections", {}) if k.endswith("_error"))
    notifications = [
        {"level": "error", "message": {"text": f"{k[: -len('_error')]}: {report['sections'][k]}"}}
        for k in errors
    ]

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "re-audit",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "fullDescription": {"text": report.get("scope_disclaimer", "")},
                        "rules": rules,
                    }
                },
                "artifacts": [
                    {
                        "location": {"uri": uri},
                        "length": report.get("size_bytes", 0),
                        "roles": ["analysisTarget"],
                    }
                ],
                "results": results,
                "invocations": [
                    {"executionSuccessful": not errors, "toolExecutionNotifications": notifications}
                ],
            }
        ],
    }


def to_json(report: dict) -> str:
    return json.dumps(render(report), indent=2, ensure_ascii=False)
