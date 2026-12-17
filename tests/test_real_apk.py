"""The APK analyzer against APKs a real Android toolchain built.

Every other APK test stands in for androguard. These APKs come from
aapt2 (binary manifest), javac + d8 (a real classes.dex, which detect_type needs before it
calls a zip an APK) and apksigner (v1/v2/v3 signatures), so the manifest parsing, the
attribute lookups and the signature-scheme detection run for real. The expectations come
from the manifests and the apksigner flags that built each file.

Needs an Android SDK (build-tools with aapt2, d8 and apksigner, and a platform android.jar)
and a JDK. They skip without them. The "real-binaries" CI job runs them on the Linux runner,
which has both, with RE_AUDIT_REQUIRE_TOOLCHAIN=1 so a missing tool fails instead of skipping.
On Windows they only run when RE_AUDIT_TEST_BUILD_TOOLS names a build-tools directory
(the runner's newest build-tools needs a newer JDK than its default); RE_AUDIT_TEST_ANDROID_JAR
pins the android.jar when that build-tools' aapt2 is too old for the newest platform.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from re_audit import report
from re_audit.analyzers import apk as apk_analyzer

PACKAGE = "com.example.probe"
DUMP = "android.permission.DUMP"

NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'

# Every setting the analyzer reads, with names spelled both ways (".Svc" and fully qualified).
LOOSE = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest {NS} package="{PACKAGE}">
  <uses-permission android:name="android.permission.CAMERA"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <permission android:name="{PACKAGE}.NORMAL" android:protectionLevel="normal"/>
  <permission android:name="{PACKAGE}.SIG" android:protectionLevel="signature"/>
  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true"
               android:label="probe">
    <activity android:name=".Main" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <service android:name=".Svc" android:exported="true"/>
    <service android:name="{PACKAGE}.QualifiedSvc" android:exported="true"/>
    <service android:name=".NormalGuardedSvc" android:exported="true" android:permission="{PACKAGE}.NORMAL"/>
    <service android:name=".SigGuardedSvc" android:exported="true" android:permission="{PACKAGE}.SIG"/>
    <service android:name=".PrivateSvc" android:exported="false"/>
    <receiver android:name=".Rcv" android:exported="true"/>
    <receiver android:name=".DumpGuardedRcv" android:exported="true" android:permission="{DUMP}"/>
    <receiver android:name=".ImplicitRcv">
      <intent-filter><action android:name="{PACKAGE}.PING"/></intent-filter>
    </receiver>
    <provider android:name=".Prov" android:authorities="{PACKAGE}.prov" android:exported="true"/>
    <provider android:name=".ReadGuardedProv" android:authorities="{PACKAGE}.ro" android:exported="true"
              android:readPermission="{DUMP}"/>
    <provider android:name=".GuardedProv" android:authorities="{PACKAGE}.g" android:exported="true"
              android:readPermission="{DUMP}" android:writePermission="{DUMP}"/>
  </application>
</manifest>
"""

# What a release build looks like, including the receiver every Jetpack app has.
CLEAN = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest {NS} package="com.example.clean">
  <application android:allowBackup="false" android:label="clean">
    <activity android:name="com.example.clean.Main" android:exported="false"/>
    <service android:name="com.example.clean.Svc" android:exported="false"/>
    <receiver android:name="androidx.profileinstaller.ProfileInstallReceiver" android:exported="true"
              android:permission="{DUMP}">
      <intent-filter><action android:name="androidx.profileinstaller.action.INSTALL_PROFILE"/></intent-filter>
    </receiver>
  </application>
</manifest>
"""


# --- finding the toolchain ---------------------------------------------------------

def _required():
    return bool(os.environ.get("RE_AUDIT_REQUIRE_TOOLCHAIN"))


def _unavailable(reason):
    (pytest.fail if _required() else pytest.skip)(reason)


def _build_tools_dir():
    pinned = os.environ.get("RE_AUDIT_TEST_BUILD_TOOLS")
    if pinned:
        return Path(pinned)
    if sys.platform == "win32":
        return None
    home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    root = Path(home) / "build-tools" if home else None
    if root is None or not root.is_dir():
        return None

    def version(p):
        return [int(x) if x.isdigit() else 0 for x in p.name.split(".")]

    candidates = [p for p in root.iterdir() if shutil.which("aapt2", path=str(p)) and shutil.which("apksigner", path=str(p))]
    return max(candidates, key=version) if candidates else None


def _android_jar(build_tools):
    pinned = os.environ.get("RE_AUDIT_TEST_ANDROID_JAR")  # an old aapt2 cannot read a newer platform's jar
    if pinned:
        return Path(pinned)
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or build_tools.parent.parent)
    platforms = [p for p in (sdk / "platforms").glob("android-*") if p.name.split("-")[1].isdigit() and (p / "android.jar").exists()]
    if not platforms:
        return None
    return max(platforms, key=lambda p: int(p.name.split("-")[1])) / "android.jar"


def _run(cmd, **kw):
    proc = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=300, **kw)
    assert proc.returncode == 0, f"{' '.join(map(str, cmd))} failed:\n{proc.stdout}\n{proc.stderr}"
    return proc


@pytest.fixture(scope="module")
def apks(tmp_path_factory):
    tools = _build_tools_dir()
    if tools is None:
        _unavailable("no Android build-tools (set ANDROID_HOME, or RE_AUDIT_TEST_BUILD_TOOLS)")
    jar = _android_jar(tools)
    exe = {name: shutil.which(name, path=str(tools)) for name in ("aapt2", "d8", "apksigner")}
    missing = [name for name, found in exe.items() if not found]
    if jar is None or missing or not shutil.which("javac") or not shutil.which("keytool"):
        _unavailable(f"incomplete Android/JDK toolchain: missing {missing or ''} android.jar={jar} "
                     f"javac={shutil.which('javac')} keytool={shutil.which('keytool')}")

    work = tmp_path_factory.mktemp("apks")
    (work / "A.java").write_text("class A { }")
    classes = work / "classes"
    classes.mkdir()
    _run_javac(work / "A.java", classes)
    dex = work / "dex"
    dex.mkdir()
    _run([exe["d8"], "--min-api", "21", "--lib", jar, "--output", dex, classes / "A.class"])

    keystore = work / "test.jks"
    # A throwaway key made here for these files; it protects nothing.
    _run(["keytool", "-genkeypair", "-keystore", keystore, "-storepass", "test-only", "-keypass", "test-only",
          "-alias", "t", "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650", "-dname", "CN=test"])

    def build(name, manifest, min_sdk, target_sdk):
        manifest_file = work / f"{name}.xml"
        manifest_file.write_text(manifest)
        out = work / f"{name}.unsigned.apk"
        _run([exe["aapt2"], "link", "-o", out, "-I", jar, "--manifest", manifest_file,
              "--min-sdk-version", min_sdk, "--target-sdk-version", target_sdk,
              "--version-code", "1", "--version-name", "1.0"])
        with zipfile.ZipFile(out, "a") as zf:
            zf.write(dex / "classes.dex", "classes.dex")
        return out

    def sign(unsigned, name, v1, v2, v3):
        out = work / f"{name}.apk"
        _run([exe["apksigner"], "sign", "--ks", keystore, "--ks-pass", "pass:test-only",
              "--v1-signing-enabled", str(v1).lower(), "--v2-signing-enabled", str(v2).lower(),
              "--v3-signing-enabled", str(v3).lower(), "--out", out, unsigned])
        return out

    loose = build("loose", LOOSE, "21", "22")
    clean = build("clean", CLEAN, "24", "34")
    return {
        "loose-unsigned": loose,
        "loose-v123": sign(loose, "loose-v123", True, True, True),
        "clean-v123": sign(clean, "clean-v123", True, True, True),
        "clean-v1": sign(clean, "clean-v1", True, False, False),
        "clean-v2": sign(clean, "clean-v2", False, True, False),
    }


def _run_javac(source, out_dir):
    # --release needs JDK 9+; older JDKs take -source/-target.
    for flags in (["--release", "8"], ["-source", "8", "-target", "8"]):
        proc = subprocess.run(["javac", *flags, "-d", str(out_dir), str(source)], capture_output=True, text=True,
                              encoding="utf-8", errors="replace")
        if proc.returncode == 0:
            return
    raise AssertionError(f"javac failed:\n{proc.stdout}\n{proc.stderr}")


def _rules(path):
    return {f["rule"] for f in report.audit_file(str(path))["findings"] if f["stage"] == "apk"}


def _short(names):
    return sorted(n.removeprefix(f"{PACKAGE}.") for n in names)


# --- the manifest, parsed for real ----------------------------------------------------

def test_the_file_is_taken_for_an_apk_and_its_manifest_is_read(apks):
    assert report.audit_file(str(apks["loose-v123"]))["detected_type"] == "apk"
    rep = apk_analyzer.analyze(str(apks["loose-v123"]))
    assert (rep.package, rep.min_sdk, rep.target_sdk) == (PACKAGE, "21", "22")
    assert (rep.debuggable, rep.allow_backup, rep.uses_cleartext_traffic) == (True, True, True)
    assert rep.dangerous_permissions == ["android.permission.CAMERA"]


def test_exported_components_are_found_whether_the_name_is_relative_or_qualified(apks):
    rep = apk_analyzer.analyze(str(apks["loose-v123"]))
    assert _short(rep.exported_activities) == ["Main"]
    # .Svc and ImplicitRcv-style names are relative in the manifest, QualifiedSvc is not;
    # NormalGuardedSvc names a permission that only has the "normal" level, so it guards nothing.
    assert _short(rep.exported_services) == ["NormalGuardedSvc", "QualifiedSvc", "Svc"]
    assert _short(rep.exported_receivers) == ["ImplicitRcv", "Rcv"]
    assert _short(rep.exported_providers) == ["Prov", "ReadGuardedProv"]


def test_components_behind_a_real_guard_are_listed_apart_and_not_flagged(apks):
    rep = apk_analyzer.analyze(str(apks["loose-v123"]))
    assert _short(name.split(" ")[0] for name in rep.permission_guarded) == [
        "DumpGuardedRcv", "GuardedProv", "SigGuardedSvc"]
    assert {"apk/exported-service", "apk/exported-receiver", "apk/exported-provider"} <= _rules(apks["loose-v123"])


def test_a_release_style_apk_with_the_profileinstaller_receiver_has_no_findings(apks):
    # This is what every Jetpack/Flutter app looks like; it used to get a MEDIUM for the receiver.
    rep = apk_analyzer.analyze(str(apks["clean-v123"]))
    assert rep.exported_receivers == []
    assert [g.split(" ")[0] for g in rep.permission_guarded] == ["androidx.profileinstaller.ProfileInstallReceiver"]
    assert _rules(apks["clean-v123"]) == set()


# --- signatures, as apksigner was told to make them ------------------------------------

@pytest.mark.parametrize("name, schemes", [
    ("loose-v123", ["v1", "v2", "v3"]),
    ("clean-v1", ["v1"]),
    ("clean-v2", ["v2"]),
    ("loose-unsigned", []),
])
def test_signature_schemes_match_what_apksigner_applied(apks, name, schemes):
    rep = apk_analyzer.analyze(str(apks[name]))
    assert rep.signature_schemes == schemes
    assert rep.is_signed is bool(schemes)


def test_signature_findings(apks):
    assert "apk/unsigned" in _rules(apks["loose-unsigned"])
    assert _rules(apks["clean-v1"]) == {"apk/v1-signature-only"}
    assert _rules(apks["clean-v2"]) == set()
    assert "apk/v1-signature-only" not in _rules(apks["loose-v123"])


def test_an_old_target_sdk_is_flagged_and_a_current_one_is_not(apks):
    assert "apk/old-target-sdk" in _rules(apks["loose-v123"])
    assert "apk/old-target-sdk" not in _rules(apks["clean-v123"])
