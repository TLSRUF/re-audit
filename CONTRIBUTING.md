# Contributing

Thanks for taking a look. re-audit is small on purpose, so a few ground rules keep it
that way.

## Ground rules

- **Static only.** No executing the target, no network requests, no Ghidra/Java
  dependency. A change that needs any of these is out of scope.
- **Untrusted input.** Everything read from a scanned file is hostile. Keep the size,
  ZIP-expansion and timeout limits in `re_audit/limits.py` on every new code path, and
  render scanned strings as text, never as markup.
- **Candidates, not verdicts.** Findings are heuristics for human review. Word them
  that way.
- **No malware in the repo.** Do not attach samples you are not allowed to share.
  Prefer a tiny synthetic fixture that reproduces the behaviour.

## Setup

```bash
git clone https://github.com/TLSRUF/re-audit.git
cd re-audit
pip install -e . pytest jsonschema
pytest tests/ -q
```

Python 3.10 or newer. Several tests scan the real
`C:\Windows\System32\notepad.exe` to catch false positives, so the full suite is
designed for Windows (CI runs on `windows-latest`, Python 3.10-3.12). On other systems
those tests will fail at the missing path; the rest still run.

The APK test is skipped unless `RE_AUDIT_TEST_APK` points at a real debug `.apk`.

## Pull requests

- One topic per PR, with a test for the behaviour you changed.
- Run `pytest tests/ -q` before pushing.
- If you change the dashboard (`re_audit/dash/dash.html`), run `re-audit scan <file>
  --dash` and look at it; the tests do not render the page.
- If you change the READMEs, change `README.md` and `README.ko.md` together.
