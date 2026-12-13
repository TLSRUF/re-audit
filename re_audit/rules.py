"""Stable identifiers for the checks that produce findings.

A rule id names *which check fired*, independent of the wording of the message
(which may change) and of the severity (which is carried by the finding). SARIF
consumers such as GitHub code scanning track alerts by rule id, so these are
part of the output contract: add new ones freely, but do not rename existing ids.
"""
from __future__ import annotations

# rule id -> short description (what the check looks for)
RULES: dict[str, str] = {
    "secrets/hardcoded-secret": "Potential hardcoded secret (credential, token or key pattern) in the file",
    "strings/risky-symbols": "File references risky functions or APIs",
    "binary/nx-disabled": "NX/DEP disabled: stack or heap pages are executable",
    "binary/no-pie": "No PIE/ASLR base randomization",
    "binary/no-relro": "No RELRO: the GOT is writable",
    "binary/no-stack-canary": "No stack canary detected",
    "binary/risky-imports": "Binary imports known memory-unsafe functions",
    "binary/insecure-rpath": "ELF RPATH/RUNPATH has empty or relative entries (library search-path hijack)",
    "binary/no-high-entropy-aslr": "64-bit PE has ASLR but not high-entropy ASLR",
    "binary/no-safeseh": "32-bit PE uses structured exception handling without SafeSEH",
    "binary/no-code-signature": "Mach-O has no code signature",
    "binary/writable-executable": "Memory region (ELF load segment, PE section) is both writable and executable",
    "binary/text-relocations": "ELF has text relocations (DT_TEXTREL): code pages are made writable at load time",
    "apk/debuggable": "android:debuggable is enabled",
    "apk/allow-backup": "android:allowBackup is not disabled",
    "apk/cleartext-traffic": "usesCleartextTraffic is enabled",
    "apk/exported-provider": "Exported ContentProvider(s)",
    "apk/exported-service": "Exported Service(s)",
    "apk/exported-receiver": "Exported BroadcastReceiver(s)",
    "apk/unsigned": "APK does not appear to be signed",
    "apk/v1-signature-only": "APK is signed with the v1 (JAR) scheme only",
    "apk/old-target-sdk": "APK targets an old Android API level",
    "apk/sensitive-permissions": "APK requests sensitive permissions",
}
