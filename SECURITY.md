# Security policy

re-audit reads files it does not trust (binaries and APKs, possibly malicious), so
the most useful security reports are about **what happens when it parses a hostile
file** or when its optional local dashboard is exposed.

## Reporting a vulnerability

Please report privately and do not open a public issue with exploit details.

1. Use GitHub's **Report a vulnerability** button on the repository's *Security* tab
   (private security advisory).
2. If that button is not available, open a public issue titled
   `Security contact request` **with no technical details**, and a private channel
   will be arranged.

This is a one-person, best-effort project: there is no guaranteed response time,
but reports are read and taken seriously.

## What counts

In scope:

- A crafted input file that makes re-audit hang, exhaust memory or disk, crash
  uncontrollably, or bypass the documented limits (file size, ZIP expansion, per-stage
  timeout).
- Anything that makes re-audit execute the target, write outside the paths you
  passed, or make a network request. The tool is designed to do none of these.
- The `--dash` dashboard being reachable from anything other than the local machine,
  or content from a scanned file being able to run script in the dashboard or the
  HTML report.
- Secret values from a scanned file leaving the process (they are intentionally never
  sent to the dashboard).

Out of scope:

- Heuristic false positives or false negatives. Findings are candidates for human
  review, not verdicts. Please open a normal issue for these.
- Vulnerabilities in the files you scan with it.
- Issues that need an attacker who already controls your machine or your account.

## Supported versions

Only the latest release on `main` receives fixes.

## Using the tool

Run it only on files you own or are explicitly authorized to test. See the scope
section of the README.
