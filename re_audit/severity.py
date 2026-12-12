"""Severity vocabulary shared by the report, the HTML report, the dashboard and
the CLI gate, so they can never disagree about what a finding's severity is.

Findings are produced as strings of the form ``"HIGH: <message>"``; this module
is the one place that parses that prefix.
"""
from __future__ import annotations

# Most to least severe. The position in this tuple is the ranking.
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def severity_of(finding: str) -> str:
    """The severity named by a finding's ``"SEV:"`` prefix, else ``"INFO"``."""
    head = finding.split(":", 1)[0].strip().upper()
    return head if head in SEVERITIES else "INFO"


def message_of(finding: str) -> str:
    """The finding text without its ``"SEV:"`` prefix."""
    head, sep, rest = finding.partition(":")
    if sep and head.strip().upper() in SEVERITIES:
        return rest.strip()
    return finding


def at_least(severity: str, threshold: str) -> bool:
    """True if `severity` is as severe as, or more severe than, `threshold`."""
    return SEVERITIES.index(severity.upper()) <= SEVERITIES.index(threshold.upper())
