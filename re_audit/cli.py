"""re-audit: static reverse-engineering-assisted vulnerability triage CLI.

Only run this against files you own or are explicitly authorized to test
(your own builds, CTF binaries, or an in-scope bug-bounty asset). This tool
performs static file analysis only -- it never sends network requests and
never executes the target.
"""
from __future__ import annotations

import sys
import time

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from . import report as report_mod
from .limits import read_file_bounded
from .severity import SEVERITIES, at_least

console = Console()
# Dashboard status goes to stderr so `scan --json` keeps a clean stdout.
err_console = Console(stderr=True)

# Exit codes of `scan`. 2 is taken by click itself (usage errors), so a tripped
# --fail-on gate uses 3 and scripts can tell the two apart.
EXIT_ERROR = 1
EXIT_GATE = 3


def _hold_open() -> None:
    """Keep the process (and with it the dashboard server) alive until Ctrl-C."""
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


@click.group()
@click.version_option(__version__, "--version", prog_name="re-audit")
def main() -> None:
    """re-audit: static RE-assisted vulnerability triage for files you're authorized to test."""


@main.command()
@click.argument("path", type=click.Path(exists=True))
@click.option("--json", "as_json", is_flag=True, help="Print the full report as JSON.")
@click.option("--out", type=click.Path(), help="Write the JSON report to this file.")
@click.option("--html", "html_out", type=click.Path(), help="Write a self-contained HTML report to this file.")
@click.option(
    "--sarif", "sarif_out", type=click.Path(),
    help="Write the findings as a SARIF 2.1.0 file (for code-scanning tools).",
)
@click.option(
    "--dash", is_flag=True,
    help="Show the run in a browser dashboard (served on 127.0.0.1 only) and keep it up until Ctrl-C.",
)
@click.option(
    "--dash-snapshot", type=click.Path(),
    help="Write a self-contained, replayable dashboard HTML file (no server needed).",
)
@click.option(
    "--fail-on", "fail_on",
    type=click.Choice([s.lower() for s in SEVERITIES], case_sensitive=False),
    help="Exit with status 3 if any finding is at or above this severity. "
         "Exits 1 instead if an analyzer failed, since the gate cannot vouch for a partial scan.",
)
def scan(
    path: str, as_json: bool, out: str | None, html_out: str | None, sarif_out: str | None,
    dash: bool, dash_snapshot: str | None, fail_on: str | None,
) -> None:
    """Run the full static audit against PATH (ELF/PE/Mach-O binary or APK).

    \b
    Exit status: 0 done (or no --fail-on), 1 error, 2 bad usage,
    3 a finding met the --fail-on threshold.
    """
    server = run = None
    if dash or dash_snapshot:
        from . import dash as dash_pkg

        run = dash_pkg.RunState(path)
        if dash:
            server = dash_pkg.DashServer().start()
            server.register(run)
            # Printed before scanning so the URL is available even if the scan fails.
            err_console.print(f"[bold]Dashboard:[/] {server.url_for(run)}")

    try:
        data = run.audit(path) if run is not None else report_mod.audit_file(path)
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        _finish_dash(server)
        sys.exit(EXIT_ERROR)

    try:
        if dash_snapshot:
            from .dash import render_snapshot

            with open(dash_snapshot, "w", encoding="utf-8") as f:
                f.write(render_snapshot(run.snapshot()))
            console.print(f"[green]Dashboard snapshot written to {dash_snapshot}[/]")
        _report_scan(data, as_json, out, html_out, sarif_out)
    finally:
        _finish_dash(server)

    if fail_on:
        code = _gate(data, fail_on)
        if code:
            sys.exit(code)


def _gate(data: dict, fail_on: str) -> int:
    """Exit status for `--fail-on`. Notes go to stderr so `--json` stays clean."""
    hits = [f for f in data.get("findings", []) if at_least(f["severity"], fail_on)]
    if hits:
        worst = min((f["severity"] for f in hits), key=SEVERITIES.index)
        err_console.print(
            f"[bold red]Gate failed:[/] {len(hits)} finding(s) at or above {fail_on.upper()} "
            f"(worst: {worst})."
        )
        return EXIT_GATE
    # No finding is not "clean" if an analyzer died before it could look.
    failed = sorted(k for k in data.get("sections", {}) if k.endswith("_error"))
    if failed:
        err_console.print(
            f"[bold red]Gate cannot pass:[/] analysis incomplete ({', '.join(failed)}); "
            "see the report for the error."
        )
        return EXIT_ERROR
    return 0


def _finish_dash(server) -> None:
    if server is None:
        return
    err_console.print("[dim]Dashboard is up -- press Ctrl-C to stop.[/]")
    _hold_open()
    server.stop()


def _report_scan(
    data: dict, as_json: bool, out: str | None, html_out: str | None, sarif_out: str | None = None,
) -> None:
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(report_mod.to_json(data))
        console.print(f"[green]Report written to {out}[/]")

    if html_out:
        from . import html_report

        with open(html_out, "w", encoding="utf-8") as f:
            f.write(html_report.render(data))
        console.print(f"[green]HTML report written to {html_out}[/]")

    if sarif_out:
        from . import sarif

        with open(sarif_out, "w", encoding="utf-8") as f:
            f.write(sarif.to_json(data))
        console.print(f"[green]SARIF report written to {sarif_out}[/]")

    if as_json:
        print(report_mod.to_json(data))
        return

    console.print(f"[bold]{data['path']}[/] -- detected type: [cyan]{data['detected_type']}[/] -- {data['size_bytes']} bytes")
    console.print(f"[dim]{data['scope_disclaimer']}[/]\n")

    if data["summary_findings"]:
        table = Table(title="Findings")
        table.add_column("Finding")
        for finding in data["summary_findings"]:
            table.add_row(finding)
        console.print(table)
    else:
        console.print("[green]No heuristic findings flagged.[/]")

    console.print("\n[dim]Run with --json for the full detailed report (strings, imports, permissions, etc).[/]")


@main.command()
@click.argument("path", type=click.Path(exists=True))
def strings(path: str) -> None:
    """Extract and classify printable strings from PATH."""
    from .analyzers import strings_scan
    from .limits import FileTooLargeError

    try:
        data = read_file_bounded(path)
    except FileTooLargeError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(1)
    rep = strings_scan.analyze(data)
    console.print(f"Total strings: {rep.total_strings}")
    if rep.urls:
        console.print(f"\n[bold]URLs ({len(rep.urls)}):[/]")
        for u in rep.urls[:50]:
            console.print(f"  {u}")
    if rep.ips:
        console.print(f"\n[bold]IPs ({len(rep.ips)}):[/]")
        for ip in rep.ips[:50]:
            console.print(f"  {ip}")
    if rep.risky_symbols:
        console.print(f"\n[bold red]Risky symbols:[/] {', '.join(rep.risky_symbols)}")
    if rep.masked:
        console.print(f"\n[dim]{rep.masked} printed value(s) had credentials masked.[/]")


@main.command()
@click.argument("path", type=click.Path(exists=True))
def secrets(path: str) -> None:
    """Scan PATH for hardcoded secret-like patterns."""
    from .analyzers import secrets as secrets_analyzer
    from .analyzers import strings_scan
    from .limits import FileTooLargeError

    try:
        data = read_file_bounded(path)
    except FileTooLargeError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(1)
    text = "\n".join(strings_scan.extract_strings(data))
    findings = secrets_analyzer.scan_text(text)
    high_entropy = secrets_analyzer.scan_high_entropy_tokens(text)

    if not findings and not high_entropy:
        console.print("[green]No secret-like patterns found.[/]")
        return

    table = Table(title="Potential secrets (redacted)")
    table.add_column("Type")
    table.add_column("Match")
    table.add_column("Context")
    for f in findings + high_entropy:
        table.add_row(f.label, f.match, f.context)
    console.print(table)


@main.command()
@click.argument("path", type=click.Path(exists=True))
def binary(path: str) -> None:
    """Check exploit mitigations and risky imports for an ELF/PE/Mach-O binary."""
    from .analyzers import binary as binary_analyzer

    try:
        rep = binary_analyzer.analyze(path)
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(1)

    console.print(f"Format: [cyan]{rep.format}[/]  Arch: {rep.arch}")
    m = rep.mitigations
    table = Table(title="Mitigations")
    table.add_column("Check")
    table.add_column("Status")
    for name, val in [
        ("NX/DEP", m.nx),
        ("PIE/ASLR", m.pie_or_aslr),
        ("RELRO", m.relro),
        ("Stack canary", m.stack_canary),
        ("CFG (PE)", m.cfg),
        ("SafeSEH (PE)", m.safe_seh),
        ("Embedded signature (PE)" if m.format == "PE" else "Signed", m.signed),
        ("Stripped", m.stripped),
    ]:
        if val is None:
            continue
        style = "green" if val in (True, "full") else "red" if val in (False, "none") else "yellow"
        if m.format == "PE" and name.startswith("Embedded signature") and val is False:
            style = "yellow"  # catalog-signed files have no embedded signature: not a defect
        table.add_row(name, f"[{style}]{val}[/]")
    console.print(table)
    if m.format == "PE" and m.signed is False:
        console.print("[dim]Only an embedded signature is read; catalog-signed files (most Windows "
                      "system binaries) show False.[/]")

    if rep.risky_imports:
        console.print(f"\n[bold red]Risky imports:[/] {', '.join(rep.risky_imports)}")


@main.command()
@click.argument("path", type=click.Path(exists=True))
def apk(path: str) -> None:
    """Static security audit of an Android APK."""
    from .analyzers import apk as apk_analyzer

    try:
        rep = apk_analyzer.analyze(path)
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(1)

    console.print(f"Package: [cyan]{rep.package}[/]  version={rep.version_name}  minSdk={rep.min_sdk} targetSdk={rep.target_sdk}")
    for finding in rep.findings:
        console.print(f"  - {finding}")
    if rep.exported_providers:
        console.print(f"\nExported providers: {rep.exported_providers}")
    if rep.exported_services:
        console.print(f"Exported services: {rep.exported_services}")
    if rep.exported_receivers:
        console.print(f"Exported receivers: {rep.exported_receivers}")
    if rep.permission_guarded:
        # markup=False: the names come from the (untrusted) manifest.
        console.print(
            f"Exported but guarded by a permission (not flagged): {rep.permission_guarded}",
            style="dim", markup=False, highlight=False,
        )


if __name__ == "__main__":
    main()
