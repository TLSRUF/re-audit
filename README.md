<p align="center">
  <img src="assets/banner.jpg" alt="re-audit: a pipeline of hexagonal stage nodes (detect, read, strings, secrets, binary or apk, summary) over a faint hex dump" width="100%">
</p>

<h1 align="center">re-audit</h1>

<p align="center">
  Static, reverse-engineering-assisted vulnerability triage,<br/>
  as a CLI <b>and</b> an MCP server your AI agent can drive.<br/>
  Ghidra/Java installs 0 · project databases 0 · network requests 0 · target executions 0.
</p>

<p align="center">
  <a href="https://github.com/TLSRUF/re-audit/actions/workflows/ci.yml"><img src="https://github.com/TLSRUF/re-audit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
  <a href="https://m8ven.ai/mcp/tlsruf-re-audit-ark0u6?s=readme"><img src="https://m8ven.ai/badge/mcp/tlsruf-re-audit-ark0u6?v=485ca08589862abef831e98e8e11387b" alt="M8ven Score"></a>
  <a href="https://glama.ai/mcp/servers/TLSRUF/re-audit"><img src="https://glama.ai/mcp/servers/TLSRUF/re-audit/badges/score.svg" alt="TLSRUF/re-audit MCP server on Glama"></a>
</p>

<p align="center">
  <b>English</b> | <a href="README.ko.md">한국어</a>
</p>

<p align="center">
  <a href="#01--why-it-hurts">01 Why it hurts</a> ·
  <a href="#02--what-changes">02 What changes</a> ·
  <a href="#03--why-trust-it">03 Why trust it</a> ·
  <a href="#04--scope">04 Scope</a> ·
  <a href="#05--get-started">05 Get started</a> ·
  <a href="#06--operations">06 Operations</a>
</p>

> **Static analysis only.** Read [04 · Scope](#04--scope) before you point it at anything you don't own.

---

## 01 · Why it hurts

<img src="assets/ch01.jpg" alt="Raw bytes everywhere and tools that never connect" width="100%">

- A first look at an unknown binary shouldn't need a **decompiler setup**. Ghidra-style tooling means a Ghidra/Java install, a project database, and a GUI to script against.
- The checks you want first -- strings, hardcoded secrets, exploit mitigations, APK manifest flags -- usually live in **separate tools with separate output formats**.
- An AI agent can't easily drive any of that, and a Ghidra-based MCP server still brings the install and the database along.
- The files are **hostile by default** (CTF samples, real malware, crafted APKs). A scanner that hangs or eats gigabytes on crafted input is part of the problem.

For triage you need a *first answer, fast*, and the heavyweight route makes you pay for depth you don't need yet. re-audit trades Ghidra's full decompiler depth for being lightweight, scriptable and CI-friendly. When a finding warrants deep manual analysis, pair it with a Ghidra/radare2 MCP server.

| Situation | Today | re-audit |
|---|---|---|
| First look at an unknown file | set up a project in a decompiler | `re-audit scan ./file` -- one report |
| Exploit mitigations (NX, PIE, RELRO, canary, CFG ...) | a checker per format | `re-audit binary` -- ELF / PE / Mach-O via LIEF |
| APK manifest risks | decode the manifest, read it by hand | `re-audit apk` |
| Hardcoded secrets | `grep` and hope | `re-audit secrets` -- patterns plus entropy, values redacted |
| Let an AI agent do it | wire up a GUI or decompiler | `re-audit-mcp` -- 6 tools over stdio |
| CI or sharing | ad-hoc notes and screenshots | `--json`, `--out`, `--html` |
| "What is it doing right now?" | nothing to look at | `--dash` -- the run, stage by stage |

## 02 · What changes

<img src="assets/ch02.jpg" alt="One connected pipeline: stages light up in order and findings flow into the summary" width="100%">

**One command, one structured report.** The pipeline is `detect → read → strings → secrets → binary | apk → summary`, and it hands back a single report with a `summary_findings` list.

```bash
re-audit scan ./my_app.apk                      # full audit, human-readable
re-audit scan ./my_app.apk --json               # full report as JSON
re-audit scan ./binary.exe --out report.json
re-audit scan ./binary.exe --html report.html   # styled, shareable HTML report
re-audit scan ./binary.exe --dash               # watch the run stage by stage in a browser (127.0.0.1)
re-audit scan ./binary.exe --dash-snapshot run.html   # self-contained, replayable dashboard file

re-audit strings ./binary.exe                   # just string extraction
re-audit secrets ./binary.exe                   # just secret-pattern scanning
re-audit binary ./binary.exe                    # just exploit-mitigation checks
re-audit apk ./my_app.apk                       # just APK manifest audit
```

![re-audit terminal demo](examples/demo.gif)

<details>
<summary>Full HTML report (click to expand screenshot)</summary>

![re-audit HTML report](examples/screenshots/report_full.png)

</details>

The terminal demo, the HTML report and the dashboard recording on this page are real output from this repo's own code, run against `notepad.exe` and the synthetic secrets fixture in `tests/` -- nothing in them is staged or fabricated. The banner and the chapter headers are illustrations drawn for this page (`scripts/make_readme_assets.py`), not tool output.

**Live dashboard (optional)** -- `--dash` (CLI) or `full_audit(path, dashboard=true)` (MCP) shows the audit as it runs, one hexagon per stage.

![re-audit dashboard](examples/screenshots/dashboard.gif)

*Real output: `re-audit scan C:\Windows\System32\notepad.exe --dash`, recorded in a browser. Playback is paced for viewing; the times shown are measured. It ends on the `binary` stage's tooltip.*

The `binary` and `apk` branches are alternatives -- the one that doesn't apply to the file type is shown as skipped. Each finished stage grows small square markers for its individual checks (NX, PIE, RELRO, exported providers, ...), findings fly into the summary node as small packets tinted by severity as they are found, and hovering a node lists its checks. A failed stage is shown as such: a timeout in `secrets` or a parse error in `binary`/`apk` lets the audit carry on with partial results, while an early failure (missing or oversize file) ends the run and the remaining stages show as skipped. State is conveyed by shape; color only reinforces it: dashed = pending, glowing outline = running, ✓ = done, ✕ = error, faded = skipped.

- **Times are measured, playback is paced.** An audit of a small file takes tens of milliseconds, so the page replays the recorded stage timings slowly enough to follow (the banner says so and shows the real total). The `ms` shown on every node is the measured value. A run that is still in progress is shown as it happens.
- **CLI:** prints `Dashboard: http://127.0.0.1:<port>/r/<token>/` and keeps serving until Ctrl-C. `--dash-snapshot FILE` writes the same view as one self-contained HTML file that replays offline.
- **MCP:** the tool result carries `dashboard_url`; the server lives as long as the MCP process. The URL points at *this machine*, so it only helps when the MCP server runs where your browser does.
- **Opt-in and local:** nothing is imported or opened unless you ask. The server binds `127.0.0.1` on a random port, serves each run only under an unguessable path, rejects foreign `Host` headers (DNS rebinding), and the page is locked down with a CSP (no external loads, no eval). Anything taken from the scanned file is sanitised and rendered as plain text, and matched secret values are never sent to the page.

**What it checks**

| Area | Checks |
|---|---|
| **Strings** | URLs, IPs, filesystem paths, references to risky functions (`strcpy`, `system`, `eval(`, `pickle.loads`, etc.) |
| **Secrets** | AWS/Google/Slack/GitHub key formats, PEM private key blocks, JWTs, generic password/API-key assignments, DB connection strings, plus high-entropy token detection for anything the regexes miss |
| **Binaries** ([LIEF](https://lief.re/)) | NX/DEP, PIE/ASLR, RELRO (ELF), stack canary, Control Flow Guard / SafeSEH (32-bit) / high-entropy ASLR (PE), embedded Authenticode signature (PE, reported only; catalog-signed files such as most Windows system binaries show `False`) and code signature (Mach-O), empty or relative `RPATH`/`RUNPATH` entries and text relocations (ELF), memory mapped both writable and executable (ELF segments, PE sections, Mach-O segments), and a curated list of memory-unsafe imports |
| **APKs** ([androguard](https://github.com/androguard/androguard)) | `debuggable`, `allowBackup`, `usesCleartextTraffic`, dangerous permissions, exported activities/services/receivers/providers that no permission guards (a component guarded by one, such as the `androidx.profileinstaller` receiver behind `android.permission.DUMP`, is listed apart as `permission_guarded` instead of being flagged), signing scheme (v1-only), and a `targetSdkVersion` below 28 |

The secret scanner also knows Stripe live keys, GitHub fine-grained tokens, SendGrid keys, npm tokens and Anthropic keys. It never prints a matched value in clear: `match` keeps only the first and last four characters, and so does the surrounding `context` -- including any other secret that sits next to it. The `strings` section is masked as well, with its own marker: a password inside a URL (`scheme://user:pw@host`) and any value matching one of the secret patterns print as `<redacted: ...>`, and a string over 8,192 characters is replaced by its length. `masked` counts the printed values this touched. Only what is printed is masked -- detection still runs on the raw strings -- and high-entropy tokens are not masked there, because that detection is heuristic. A report is still derived from the file; share it accordingly.

## 03 · Why trust it

<img src="assets/ch03.jpg" alt="83 passing checks and one skipped" width="100%">

- **Measured, not guessed** -- a scan of `notepad.exe` (352 KB) took roughly 50-85 ms end to end across several runs on the development machine (Windows; yours will differ). The dashboard shows the per-stage numbers.
- **Real artifacts, not mocks** -- the tests run against `C:\Windows\System32\notepad.exe` and synthetic secret fixtures. CI runs on `windows-latest` for Python 3.10, 3.11 and 3.12, smoke-tests the CLI, and asserts the MCP server registers all 6 tools. A second job, `real-binaries`, compiles ELF binaries (Linux) and Mach-O binaries (macOS) with the runner's own compiler and builds APKs with the Android SDK (`aapt2`, `d8`, `apksigner`), then checks the analyzer against the flags it was built with -- and, for Mach-O, against `codesign`, `otool` and `nm`.
- **468 tests** -- `pytest tests/ -q` gives 424 passed, 44 skipped on a Windows machine with no C compiler or Android SDK (as of 2026-12-18). The skips are the real-toolchain tests, which the `real-binaries` CI job runs on Linux and macOS, and the APK end-to-end test, which needs a real debug `.apk` you own (`RE_AUDIT_TEST_APK`).
- **Built for hostile input** -- re-audit's whole job is parsing files you don't necessarily trust, so a scan running on attacker-chosen bytes is the normal case. A [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill) review of this repo found and fixed two concrete DoS vectors, both confirmed with real local measurements before the fix:
  - A ~50-byte crafted string could hang the secrets scanner for minutes (ReDoS in a regex) -- fixed by rewriting it as a linear-time check.
  - A sub-2MB crafted APK could force ~1-2GB of memory via decompression-bomb amplification in a dependency -- fixed with a header-only size check before any entry is decompressed.
- **Defense in depth** -- every entry point enforces a file-size cap (300 MB) and wraps regex-based scanning in a wall-clock timeout (30 s), so a future pathological pattern degrades to a clear error instead of a hang (`re_audit/limits.py`).
- **Candidates, not verdicts** -- findings are **heuristic candidates for human review**, not confirmed, exploitable vulnerabilities.

**Easy to get wrong:**

| Easy mistake | What actually happens |
|---|---|
| Reporting a finding to a vendor as-is | They are unverified candidates. Verify manually first |
| Expecting Ghidra-grade decompilation | Not included. Pair with a Ghidra/radare2 MCP server for deep analysis |
| Reading a Mach-O result as covering every architecture of a universal binary | Only the first slice is analyzed, and `mitigations.notes` says how many there were. 64-bit fat headers are not read at all (LIEF does not support them) |
| Reading `stack_canary: null` on an ELF as "no canary" | A statically linked file has no dynamic symbols to tell by (`__stack_chk_fail` comes from libc.a whether or not the program uses canaries), so it is reported as unknown and `mitigations.notes` says so |
| Reading the dashboard animation speed as scan speed | Playback is paced for viewing. The `ms` on each node is the measured time |
| Sharing a `dashboard_url` from the MCP server | It points at the machine the server runs on, so it only helps when your browser is there too |
| Expecting `--dash` to exit when the scan ends | The CLI keeps serving until Ctrl-C |
| "It's static-only, so it's fine against anything" | Safe to run on any file on your disk, but that doesn't make it legal to test a service you don't own. See [Scope](#04--scope) |

## 04 · Scope

<img src="assets/ch04.jpg" alt="Four zeros: no network requests, no executions, no installs, no databases" width="100%">

**Read this first.** The tool is **static-analysis only**. What it does not do is the point:

| | |
|---|---|
| **Network requests 0** | It never sends one. The optional [live dashboard](#02--what-changes) is the one thing that opens a socket: a listener on `127.0.0.1` only, and only when you ask for it. It still sends nothing out. |
| **Target executions 0** | It never executes, launches, or instruments the target. It only reads bytes from a local file you point it at. |
| **Ghidra/Java installs 0** | Nothing to install beyond the Python dependencies (LIEF, androguard, click, rich, mcp). |
| **Project databases 0** | No database to create or clean up. |
| **Surprise sockets 0** | Opt-in: the dashboard module isn't even imported unless you ask, so the default scan and MCP paths open no socket. |

That makes it safe to run on anything sitting on your disk. It does **not** make it legal to run *against a service you don't own or aren't authorized to test*. Before pointing this at anything:

- **Your own code/builds** -- always fine.
- **CTF binaries, crackmes, deliberately vulnerable apps** (Juice Shop, DVWA, HackTheBox/picoCTF targets) -- fine.
- **A real company's app or website** -- only if you have a signed authorization, or the target has a published bug-bounty / vulnerability disclosure program (HackerOne, Bugcrowd, or the vendor's own `security.txt` / bounty page) and your activity stays inside its stated scope and rules.
- If no scope or program exists, don't test it. Report findings only through the vendor's official security contact, or via a national CERT (e.g. KISA in Korea) if there's no direct channel. Never demand payment for a report you weren't invited to submit -- that can be read as extortion.

Findings this tool produces are **heuristic candidates for human review**, not confirmed, exploitable vulnerabilities. Always verify manually before reporting anything to a vendor.

## 05 · Get started

<img src="assets/ch05.jpg" alt="One source fans out into two branches, merges into a summary, then into three outputs" width="100%">

re-audit isn't published on PyPI yet, so install from source (Python 3.10+):

```bash
git clone https://github.com/TLSRUF/re-audit
cd re-audit
pip install -e .
re-audit scan ./my_app.apk
```

**MCP server** -- run it directly with `re-audit-mcp`, or register it with Claude Code (`claude mcp add re-audit -- re-audit-mcp`) or your MCP client's config, pointing it at `re-audit-mcp` (stdio transport). Exposed tools:

| Tool | Purpose |
|---|---|
| `detect_file_type` | Identify ELF / PE / Mach-O / APK / JAR by magic bytes |
| `scan_strings` | Extract + classify strings (URLs, IPs, paths, risky API names); credentials in the output are masked |
| `scan_secrets` | Hardcoded credential/token/key pattern + high-entropy scan (redacted) |
| `scan_binary_mitigations` | NX, PIE/ASLR, RELRO, stack canary, CFG, high-entropy ASLR, RPATH/RUNPATH, text relocations, writable+executable memory, risky imports |
| `scan_apk` | Debuggable/backup/cleartext flags, dangerous permissions, exported components, signing schemes, targetSdk |
| `full_audit` | Runs all of the above and merges into one report (`dashboard=true` also returns a `dashboard_url`) |

The server's instructions tell the connected agent to confirm the target is in-scope before scanning and to present findings as unverified candidates -- but that's a prompt-level nudge, not an enforcement mechanism. The scope decision is still yours.

**Recipes**

| | When | Key |
|---|---|---|
| **A. Quick triage** | an unknown file | `re-audit scan <file>` |
| **B. CI gate / archive** | pipelines | `--fail-on high`, `--json`, `--out report.json`, `--sarif scan.sarif` |
| **C. Share with people** | review, hand-off | `--html report.html` |
| **D. Watch it run** | demos, debugging a slow stage | `--dash`, or `--dash-snapshot run.html` for a file that replays offline |
| **E. One check only** | focused question | `strings` / `secrets` / `binary` / `apk` |
| **F. Let an agent drive** | Claude Code and other MCP clients | `re-audit-mcp` + `full_audit` |

**CI gate**

```bash
re-audit scan ./app.apk --fail-on high --out report.json
```

Exit status: `0` done (or no `--fail-on`), `1` error, `2` bad usage (click's own code), `3` a finding met the threshold. `--fail-on` takes `critical`, `high`, `medium`, `low` or `info` and trips on that severity and anything above it. If an analyzer failed (the report has a `*_error` section) and no finding met the threshold, the gate exits `1` instead of passing -- a scan that couldn't look is not a clean scan. Today's checks use all five levels, though `CRITICAL` comes only from the APK `debuggable` check.

The JSON report carries the findings twice: `summary_findings` (the `"HIGH: ..."` strings, unchanged) and `findings` (`{stage, rule, severity, message}`, for scripts). `rule` is a stable id for the check that fired (`binary/no-pie`, `apk/exported-provider`, ... -- see [`re_audit/rules.py`](re_audit/rules.py)); the wording of `message` may change, the id will not.

`--sarif scan.sarif` writes the same findings as SARIF 2.1.0 for tools that ingest it. Each result carries its `ruleId`, a level (`CRITICAL`/`HIGH` → error, `MEDIUM` → warning, the rest → note) and the scanned file as its only location -- no line numbers, because the findings are about the file as a whole. A crashed analyzer is recorded as an unsuccessful invocation rather than as "zero results". The test suite validates the output against the official OASIS SARIF 2.1.0 JSON schema (vendored in `tests/fixtures/`), including awkward file paths. The output of a real compiler was uploaded to GitHub code scanning, both through the API and by running the example workflow below on GitHub Actions: it was accepted without errors or warnings, and every result became one alert. With no line to point at, GitHub places each alert at line 1 of the file.

**GitHub code scanning** -- [`examples/github-code-scanning.yml`](examples/github-code-scanning.yml) is a workflow to copy: it scans a build artifact, uploads the SARIF, and fails the job when `--fail-on` trips. Two details are easy to get wrong. The upload step needs `always()`, otherwise a failed gate skips it, and a failed gate is exactly when the findings are wanted. A pull request from a fork gets a read-only token, so the upload is skipped there. Every rule also carries remediation text (SARIF `help`), and every result a fingerprint (`reAuditFinding/v1`, built from the rule id and the file path, not from the message) that code scanning uses to recognise the same finding in the next upload. Checked against GitHub: uploading the same findings again opened no new alerts, a finding that disappeared was closed as fixed, and a finding whose message changed (a count, a list) stayed the same alert with the new text. The alerts describe a built file rather than source lines, so there is nothing to annotate in a diff. Code scanning is free on public repositories; private ones need GitHub's paid code-security product.

**Layout**

| Path | Role |
|---|---|
| [`re_audit/cli.py`](re_audit/cli.py) | the `re-audit` command |
| [`re_audit/mcp_server.py`](re_audit/mcp_server.py) | the MCP server (6 tools) |
| [`re_audit/report.py`](re_audit/report.py) | the pipeline: combines the analyzers into one report and emits per-stage progress events |
| [`re_audit/analyzers/`](re_audit/analyzers/) | `strings_scan`, `secrets`, `binary` (LIEF), `apk` (androguard) |
| [`re_audit/detect.py`](re_audit/detect.py) | file-type sniffing by magic bytes |
| [`re_audit/limits.py`](re_audit/limits.py) | file-size cap and wall-clock timeout for untrusted input |
| [`re_audit/rules.py`](re_audit/rules.py), [`re_audit/sarif.py`](re_audit/sarif.py) | stable rule ids for findings, and the SARIF 2.1.0 renderer built on them |
| [`re_audit/severity.py`](re_audit/severity.py) | the one parser for finding severities, shared by the report, the dashboard and the `--fail-on` gate |
| [`re_audit/html_report.py`](re_audit/html_report.py) | self-contained HTML report |
| [`re_audit/dash/`](re_audit/dash/) | the optional live dashboard: `state.py`, `server.py`, `dash.html` (single file, no external assets) |
| [`tests/`](tests/) | tests against real artifacts and synthetic fixtures |
| [`scripts/`](scripts/) | `make_demo_gif.py` (terminal demo), `make_readme_assets.py` (banner and chapter headers) |
| [`examples/`](examples/) | demo GIF, sample HTML report, screenshots |

## 06 · Operations

<img src="assets/ch06.jpg" alt="A loop of stages that keeps checking itself" width="100%">

```bash
pip install -e .
pip install pytest jsonschema pyyaml   # jsonschema: validates the SARIF output against the official schema; pyyaml: reads the example workflow
pytest tests/ -v
```

Tests run against real artifacts (`C:\Windows\System32\notepad.exe`) rather than mocks, so CI runs on `windows-latest`. The APK analyzer's end-to-end test needs a real debug `.apk` you own -- point `RE_AUDIT_TEST_APK` at one locally to run it; it's skipped otherwise (no binary fixtures are committed to keep the repo small). `tests/test_real_binaries.py` and `tests/test_real_apk.py` build their files on the fly and skip without a compiler or an Android SDK; set `RE_AUDIT_TEST_CC` to use another compiler (for instance an Android NDK clang) and `RE_AUDIT_TEST_BUILD_TOOLS` / `RE_AUDIT_TEST_ANDROID_JAR` to pin the Android tools.

**Regenerating the visuals**

```bash
python scripts/make_demo_gif.py        # examples/demo.gif -- pure Pillow, hand-renders the terminal frames (no pty/ffmpeg)
python scripts/make_readme_assets.py   # assets/*.jpg -- pure Pillow, needs a monospace TrueType font
```

`examples/screenshots/dashboard.gif` is a browser recording of `re-audit scan <file> --dash`.

## License

[MIT](LICENSE)
