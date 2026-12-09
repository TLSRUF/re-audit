# re-audit

**English** | [한국어](README.ko.md)

[![CI](https://github.com/TLSRUF/re-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/TLSRUF/re-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/tlsruf-re-audit-ark0u6?v=485ca08589862abef831e98e8e11387b)](https://m8ven.ai/mcp/tlsruf-re-audit-ark0u6?s=readme)

Static, reverse-engineering-assisted vulnerability triage, as a CLI **and**
an MCP server so an AI agent (Claude Code, etc.) can drive it.

**Why this instead of a Ghidra-based MCP server:** no Ghidra/Java install,
no project database, no GUI to script against -- `pip install re-audit`
and you get an answer in seconds. It trades Ghidra's full decompiler depth
for being lightweight, scriptable, and CI-friendly; pair it with a
Ghidra/radare2 MCP server for deep manual analysis when a finding here
warrants it.

It extracts strings, flags hardcoded-secret patterns, checks ELF/PE/Mach-O
exploit mitigations, and audits Android APK manifests -- then hands back a
single structured report with a `summary_findings` list.

![re-audit terminal demo](examples/demo.gif)

<details>
<summary>Full HTML report (click to expand screenshot)</summary>

![re-audit HTML report](examples/screenshots/report_full.png)

</details>

Everything shown above is real output from this repo's own code, run
against `notepad.exe` and the synthetic secrets fixture in `tests/` --
nothing in these assets is staged or fabricated.

## Scope -- read this first

This tool is **static-analysis only**:

- It never sends a network request.
- It never executes, launches, or instruments the target.
- It only reads bytes from a local file you point it at.

(The optional [live dashboard](#live-dashboard-optional) is the one thing that
opens a socket: a listener on `127.0.0.1` only, and only when you ask for it.
It still sends nothing out.)

That makes it safe to run on anything sitting on your disk. It does **not**
make it legal to run *against a service you don't own or aren't authorized
to test*. Before pointing this at anything:

- **Your own code/builds** -- always fine.
- **CTF binaries, crackmes, deliberately vulnerable apps** (Juice Shop,
  DVWA, HackTheBox/picoCTF targets) -- fine.
- **A real company's app or website** -- only if you have a signed
  authorization, or the target has a published bug-bounty / vulnerability
  disclosure program (HackerOne, Bugcrowd, or the vendor's own
  `security.txt` / bounty page) and your activity stays inside its stated
  scope and rules.
- If no scope or program exists, don't test it. Report findings only
  through the vendor's official security contact, or via a national CERT
  (e.g. KISA in Korea) if there's no direct channel. Never demand payment
  for a report you weren't invited to submit -- that can be read as
  extortion.

Findings this tool produces are **heuristic candidates for human review**,
not confirmed, exploitable vulnerabilities. Always verify manually before
reporting anything to a vendor.

## Install

```bash
pip install -e .
```

## CLI usage

```bash
re-audit scan ./my_app.apk               # full audit, human-readable
re-audit scan ./my_app.apk --json        # full report as JSON
re-audit scan ./binary.exe --out report.json
re-audit scan ./binary.exe --html report.html   # styled, shareable HTML report
re-audit scan ./binary.exe --dash        # watch the run stage by stage in a browser (127.0.0.1)
re-audit scan ./binary.exe --dash-snapshot run.html   # self-contained, replayable dashboard file

re-audit strings ./binary.exe            # just string extraction
re-audit secrets ./binary.exe            # just secret-pattern scanning
re-audit binary ./binary.exe             # just exploit-mitigation checks
re-audit apk ./my_app.apk                # just APK manifest audit
```

## MCP server usage

Run directly:

```bash
re-audit-mcp
```

Or register it with Claude Code (`claude mcp add`) / your MCP client's
config, pointing it at `re-audit-mcp` (stdio transport). Exposed tools:

| Tool | Purpose |
|---|---|
| `detect_file_type` | Identify ELF / PE / Mach-O / APK / JAR by magic bytes |
| `scan_strings` | Extract + classify strings (URLs, IPs, paths, risky API names) |
| `scan_secrets` | Hardcoded credential/token/key pattern + high-entropy scan (redacted) |
| `scan_binary_mitigations` | NX, PIE/ASLR, RELRO, stack canary, CFG, risky imports |
| `scan_apk` | Debuggable/backup/cleartext flags, dangerous permissions, exported components |
| `full_audit` | Runs all of the above and merges into one report (`dashboard=true` also returns a `dashboard_url`) |

The server's instructions tell the connected agent to confirm the target
is in-scope before scanning and to present findings as unverified
candidates -- but that's a prompt-level nudge, not an enforcement
mechanism. The scope decision is still yours.

## Live dashboard (optional)

![re-audit dashboard](examples/screenshots/dashboard.jpg)

*Real output: `re-audit scan C:\Windows\System32\notepad.exe --dash`, hovering the `binary` stage.*

`--dash` (CLI) or `full_audit(path, dashboard=true)` (MCP) shows the audit as
it runs, one node per stage: `detect → read → strings → secrets → binary | apk
→ summary`. The `binary` and `apk` branches are alternatives -- the one that
doesn't apply to the file type is shown as skipped. Each finished stage grows
small satellite dots for its individual checks (NX, PIE, RELRO, exported
providers, ...), findings fly into the summary node as they are found, and
hovering a node lists its checks. A failed stage is shown as such: a timeout
in `secrets` or a parse error in `binary`/`apk` lets the audit carry on with
partial results, while an early failure (missing or oversize file) ends the
run and the remaining stages show as skipped. State is conveyed by shape, not
color: dashed = pending, ring = running, ✓ = done, ✕ = error, faded = skipped.

- **Times are measured, playback is paced.** An audit of a small file takes
  tens of milliseconds, so the page replays the recorded stage timings slowly enough
  to follow (the banner says so and shows the real total). The `ms` shown on
  every node is the measured value. A run that is still in progress is shown
  as it happens.
- **CLI:** prints `Dashboard: http://127.0.0.1:<port>/r/<token>/` and keeps
  serving until Ctrl-C. `--dash-snapshot FILE` writes the same view as one
  self-contained HTML file that replays offline.
- **MCP:** the tool result carries `dashboard_url`; the server lives as long
  as the MCP process. The URL points at *this machine*, so it only helps when
  the MCP server runs where your browser does.
- **Opt-in and local:** nothing is imported or opened unless you ask. The
  server binds `127.0.0.1` on a random port, serves each run only under an
  unguessable path, rejects foreign `Host` headers (DNS rebinding), and the
  page is locked down with a CSP (no external loads, no eval). Anything taken
  from the scanned file is sanitised and rendered as plain text, and matched
  secret values are never sent to the page.

## What it checks

- **Strings**: URLs, IPs, filesystem paths, references to risky functions
  (`strcpy`, `system`, `eval(`, `pickle.loads`, etc.)
- **Secrets**: AWS/Google/Slack/GitHub key formats, PEM private key blocks,
  JWTs, generic password/API-key assignments, DB connection strings, plus
  high-entropy token detection for anything the regexes miss.
- **Binaries** (via [LIEF](https://lief.re/)): NX/DEP, PIE/ASLR, RELRO
  (ELF), stack canary, Control Flow Guard / SafeSEH (PE), Authenticode
  signature, and a curated list of memory-unsafe imports.
- **APKs** (via [androguard](https://github.com/androguard/androguard)):
  `debuggable`, `allowBackup`, `usesCleartextTraffic`, dangerous
  permissions, and exported activities/services/receivers/providers
  without `exported="false"`.

## Robustness against adversarial input

re-audit's whole job is parsing files you don't necessarily trust (CTF
samples, real malware, hostile APKs), so a scan running on attacker-chosen
bytes is the normal case, not an edge case. A [Cloudflare
security-audit-skill](https://github.com/cloudflare/security-audit-skill)
review of this repo found and fixed two concrete DoS vectors along those
lines, both confirmed with real local measurements before the fix:

- A ~50-byte crafted string could hang the secrets scanner for minutes
  (ReDoS in a regex) -- fixed by rewriting it as a linear-time check.
- A sub-2MB crafted APK could force ~1-2GB of memory via decompression-bomb
  amplification in a dependency -- fixed with a header-only size check
  before any entry is decompressed.

As defense in depth, every entry point now enforces a file-size cap
(`re_audit/limits.py`) and wraps regex-based scanning in a wall-clock
timeout, so a future pathological pattern degrades to a clear error
instead of a hang.

## Development

```bash
pip install -e .
pip install pytest
pytest tests/ -v
```

Tests run against real artifacts (`C:\Windows\System32\notepad.exe`) rather
than mocks, so CI runs on `windows-latest`. The APK analyzer's end-to-end
test needs a real debug `.apk` you own -- point `RE_AUDIT_TEST_APK` at one
locally to run it; it's skipped otherwise (no binary fixtures are committed
to keep the repo small).

To regenerate `examples/demo.gif`: `python scripts/make_demo_gif.py` (pure
Pillow, hand-renders the terminal frames -- no pty/ffmpeg dependency).

## License

MIT
