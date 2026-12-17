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


# rule id -> what to do about it, shown on the code-scanning alert page. Written in
# the small Markdown subset that renders everywhere (backticks only); the plain-text
# form for SARIF `help.text` is this with the backticks removed. These are general
# remediation hints for a heuristic finding, not a verdict on the file.
HELP: dict[str, str] = {
    "secrets/hardcoded-secret": (
        "Anything shipped inside a binary or package can be extracted by whoever has the file. "
        "If the match is a real credential, remove it from the file and rotate it, then load it "
        "at runtime from a secret store or keep it on the server side. The scan is pattern "
        "matching, so confirm each hit first: test keys and documentation examples match too."
    ),
    "strings/risky-symbols": (
        "The file references functions or APIs that are common sources of memory-corruption or "
        "command-injection bugs (for example `strcpy`, `sprintf`, `system`). A reference alone is "
        "not a vulnerability: check whether untrusted input can reach the call, and prefer bounded "
        "or argument-vector alternatives (`snprintf`, `execve`)."
    ),
    "binary/nx-disabled": (
        "Stack or heap pages are executable, so injected code can run from them. Link with a "
        "non-executable stack (`-Wl,-z,noexecstack` for ELF, `/NXCOMPAT` for PE) and remove any "
        "need for executable data pages."
    ),
    "binary/no-pie": (
        "The program loads at a fixed address, which defeats ASLR for its own code. Build and link "
        "it position-independent: `-fPIE -pie` with GCC or Clang, `/DYNAMICBASE` with MSVC."
    ),
    "binary/no-relro": (
        "The GOT stays writable after startup, which makes GOT-overwrite attacks easier. Link with "
        "`-Wl,-z,relro,-z,now` for full RELRO."
    ),
    "binary/no-stack-canary": (
        "No stack-protector instrumentation was found, so a stack buffer overflow can overwrite the "
        "return address unnoticed. Compile with `-fstack-protector-strong` (GCC, Clang) or `/GS` "
        "(MSVC). A statically linked ELF has no dynamic symbols to judge this from; that case is "
        "reported as unknown, not as missing."
    ),
    "binary/risky-imports": (
        "The binary imports memory-unsafe C library functions such as `strcpy` or `sprintf`. "
        "Replace them with bounded variants (`snprintf`, `strlcpy`, `fgets`) and review the call "
        "sites that take external input."
    ),
    "binary/insecure-rpath": (
        "RPATH/RUNPATH has an empty or relative entry, so the loader can pick up a library from a "
        "directory an attacker controls. Use absolute paths to directories only trusted users can "
        "write, or `$ORIGIN`-based entries for directories shipped with the program."
    ),
    "binary/no-high-entropy-aslr": (
        "A 64-bit PE with ASLR but without high-entropy ASLR gets far fewer random bits in its base "
        "address. Link with `/HIGHENTROPYVA` together with `/DYNAMICBASE`."
    ),
    "binary/no-safeseh": (
        "A 32-bit PE uses structured exception handling without a SafeSEH table, so an overwritten "
        "exception handler can redirect control. Link with `/SAFESEH` and rebuild the objects and "
        "libraries that lack SafeSEH support."
    ),
    "binary/no-code-signature": (
        "The Mach-O file carries no code signature; Apple silicon refuses to run unsigned code and "
        "Gatekeeper expects a signature (and notarization) on distributed software. Sign it with "
        "`codesign`, using a Developer ID identity for distribution. An ad-hoc signature counts "
        "as present here."
    ),
    "binary/writable-executable": (
        "A memory region (an ELF load segment or a PE section) is both writable and executable, so "
        "code can be modified and run in place. Keep code and data in separate regions (W^X): drop "
        "the write flag from code and the execute flag from data, and check linker scripts and "
        "section flags that ask for both."
    ),
    "binary/text-relocations": (
        "The ELF has text relocations (`DT_TEXTREL`): the loader has to make code pages writable to "
        "patch them. Rebuild every object with `-fPIC` and link with `-Wl,-z,text` so the linker "
        "fails instead of emitting them."
    ),
    "apk/debuggable": (
        "`android:debuggable` is on, so anyone can attach a debugger and read the app's memory and "
        "data. Remove the attribute (release builds are not debuggable by default) and ship the "
        "release variant."
    ),
    "apk/allow-backup": (
        "`android:allowBackup` is not disabled, so app data can be pulled out with `adb backup` or "
        "cloud backup. Set `android:allowBackup=\"false\"`, or limit what is backed up with "
        "`android:dataExtractionRules`."
    ),
    "apk/cleartext-traffic": (
        "`usesCleartextTraffic` allows plain HTTP, so traffic can be read or altered on the "
        "network. Set `android:usesCleartextTraffic=\"false\"` and use HTTPS; if a few hosts "
        "really need HTTP, scope that to them in a network security config."
    ),
    "apk/exported-provider": (
        "An exported ContentProvider can be called by any app on the device. Set "
        "`android:exported=\"false\"` unless it is meant to be public, or guard it with a "
        "permission (`android:permission`, or both `readPermission` and `writePermission`); "
        "providers guarded that way are not flagged."
    ),
    "apk/exported-service": (
        "An exported Service can be started or bound by any app. Set `android:exported=\"false\"` "
        "unless it is part of the app's public interface, or require a signature-level permission "
        "with `android:permission` (guarded services are not flagged)."
    ),
    "apk/exported-receiver": (
        "An exported BroadcastReceiver accepts broadcasts from any app. Set "
        "`android:exported=\"false\"` unless it must be public, or require a signature-level "
        "permission with `android:permission` (guarded receivers are not flagged)."
    ),
    "apk/unsigned": (
        "No APK signature was found, so the package cannot be installed on an ordinary device and "
        "its origin cannot be verified. Sign it with `apksigner` (v2 scheme or newer)."
    ),
    "apk/v1-signature-only": (
        "Only the v1 (JAR) signature is present. It does not cover the whole file and is exposed to "
        "the Janus flaw on Android 5.0 to 8.0. Sign with `apksigner` using the v2 scheme or newer."
    ),
    "apk/old-target-sdk": (
        "The app targets an old Android API level, so newer platform security and privacy changes "
        "do not apply to it, and app stores may refuse it. Raise `targetSdkVersion` and test."
    ),
    "apk/sensitive-permissions": (
        "The app requests permissions that expose sensitive data or capabilities (for example SMS, "
        "contacts, location, camera). Check that each one is needed and drop the rest."
    ),
}
