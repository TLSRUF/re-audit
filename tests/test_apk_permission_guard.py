"""Exported components that name a permission, and components whose manifest name is relative.

Found on real APKs: every Jetpack/Flutter app ships androidx.profileinstaller's receiver,
exported but guarded by android.permission.DUMP (only the system and adb shell hold it), and
re-audit reported it as "exported BroadcastReceiver -- check for spoofable broadcasts".
Separately, androguard lists components fully qualified but looks attributes up by the raw
manifest text, so a manifest that says ".Svc" made the component look not exported.

The stand-in below reproduces that androguard behaviour; tests/test_real_apk.py runs the same
cases against APKs a real toolchain built.
"""
from __future__ import annotations

import pytest

from re_audit.analyzers import apk as apk_mod
from tests.test_sarif import _FakeAPK

DUMP = "android.permission.DUMP"


class _ManifestAPK(_FakeAPK):
    """Components as in a manifest: `raw` is the text of android:name (".Svc", "Svc" or a
    qualified name), `attrs` its attributes. The lists come back qualified; lookups need the raw text."""

    signed = True
    schemes = ("v1", "v2")
    target_sdk = "34"
    package = "com.app"
    components: dict = {}
    declared: dict | None = {}

    def _qualify(self, raw):
        if raw.startswith("."):
            return self.package + raw
        return raw if "." in raw else f"{self.package}.{raw}"

    def _names(self, tag):
        return [self._qualify(c["raw"]) for c in self.components.get(tag, [])]

    def get_activities(self): return self._names("activity")
    def get_services(self): return self._names("service")
    def get_receivers(self): return self._names("receiver")
    def get_providers(self): return self._names("provider")
    def get_package(self): return self.package

    def _component(self, tag, name):
        return next((c for c in self.components.get(tag, []) if c["raw"] == name), None)

    def get_attribute_value(self, tag, attr, name=None):
        if tag == "application":
            return None
        component = self._component(tag, name)
        return component["attrs"].get(attr) if component else None

    def get_intent_filters(self, tag, name):
        component = self._component(tag, name)
        return {"action": ["x"]} if component and component.get("filter") else {}

    def get_declared_permissions_details(self):
        if self.declared is None:
            raise AttributeError("an androguard without this method")
        return {n: {"protectionLevel": level} for n, level in self.declared.items()}


def _run(monkeypatch, components, declared=None, package="com.app"):
    fake = type("Fake", (_ManifestAPK,), {"components": components, "declared": declared if declared is not None else {},
                                           "package": package})
    monkeypatch.setattr(apk_mod, "APK", fake)
    monkeypatch.setattr(apk_mod, "check_file_size", lambda path: None)
    monkeypatch.setattr(apk_mod, "_reject_zip_bomb", lambda path: None)
    return apk_mod.analyze("whatever.apk")


def _c(raw, **attrs):
    filt = attrs.pop("filter", False)
    return {"raw": raw, "attrs": {"exported": "true", **attrs}, "filter": filt}


def test_an_exported_receiver_guarded_by_a_platform_permission_is_not_flagged(monkeypatch):
    rep = _run(monkeypatch, {"receiver": [_c("androidx.profileinstaller.ProfileInstallReceiver", permission=DUMP)]})
    assert rep.exported_receivers == []
    assert "apk/exported-receiver" not in rep.finding_rules
    assert rep.permission_guarded == [f"androidx.profileinstaller.ProfileInstallReceiver ({DUMP})"]


def test_an_unguarded_exported_receiver_is_still_flagged(monkeypatch):
    rep = _run(monkeypatch, {"receiver": [_c("com.app.Rcv")]})
    assert rep.exported_receivers == ["com.app.Rcv"]
    assert "apk/exported-receiver" in rep.finding_rules
    assert rep.permission_guarded == []


@pytest.mark.parametrize("level, guarded", [
    ("0x00000000", False),   # normal: any app that asks gets it
    ("0x00000001", True),    # dangerous: the user has to grant it
    ("0x00000002", True),    # signature
    ("0x00000012", True),    # signature | privileged: only the low bits are the level
    ("0x00000010", False),   # a flag on its own does not raise normal to anything
    ("None", False),         # no protectionLevel attribute means normal
])
def test_a_permission_the_app_declares_guards_only_above_the_normal_level(monkeypatch, level, guarded):
    rep = _run(monkeypatch, {"service": [_c("com.app.Svc", permission="com.app.PERM")]}, {"com.app.PERM": level})
    assert (rep.exported_services == []) is guarded
    assert bool(rep.permission_guarded) is guarded
    assert ("apk/exported-service" in rep.finding_rules) is (not guarded)


def test_an_empty_permission_attribute_guards_nothing(monkeypatch):
    rep = _run(monkeypatch, {"service": [_c("com.app.Svc", permission="")]})
    assert rep.exported_services == ["com.app.Svc"]


def test_a_provider_needs_both_read_and_write_guarded(monkeypatch):
    rep = _run(monkeypatch, {"provider": [
        _c("com.app.ReadOnly", readPermission=DUMP),
        _c("com.app.WriteOnly", writePermission=DUMP),
        _c("com.app.Both", readPermission=DUMP, writePermission=DUMP),
        _c("com.app.Whole", permission=DUMP),
    ]})
    assert rep.exported_providers == ["com.app.ReadOnly", "com.app.WriteOnly"]
    assert sorted(g.split(" ")[0] for g in rep.permission_guarded) == ["com.app.Both", "com.app.Whole"]


def test_a_component_that_is_not_exported_is_not_listed_as_guarded(monkeypatch):
    rep = _run(monkeypatch, {"service": [_c("com.app.Svc", exported="false", permission=DUMP)]})
    assert rep.exported_services == [] and rep.permission_guarded == []


def test_an_implicitly_exported_component_can_be_guarded_too(monkeypatch):
    # no android:exported, but an intent filter: exported by default below API 31
    rep = _run(monkeypatch, {"receiver": [{"raw": "com.app.Rcv", "attrs": {"permission": DUMP}, "filter": True}]})
    assert rep.exported_receivers == [] and len(rep.permission_guarded) == 1


def test_guards_still_work_when_androguard_cannot_list_declared_permissions(monkeypatch):
    fake = type("Fake", (_ManifestAPK,), {"components": {"receiver": [_c("com.app.Rcv", permission=DUMP)]},
                                           "declared": None})
    monkeypatch.setattr(apk_mod, "APK", fake)
    monkeypatch.setattr(apk_mod, "check_file_size", lambda path: None)
    monkeypatch.setattr(apk_mod, "_reject_zip_bomb", lambda path: None)
    assert apk_mod.analyze("whatever.apk").exported_receivers == []


# --- relative names in the manifest ---------------------------------------------

@pytest.mark.parametrize("raw", [".Svc", "Svc", "com.app.Svc"])
def test_a_component_is_found_whatever_way_the_manifest_spells_its_name(monkeypatch, raw):
    rep = _run(monkeypatch, {"service": [_c(raw)]})
    assert rep.exported_services == ["com.app.Svc"]


@pytest.mark.parametrize("raw", [".Rcv", "Rcv", "com.app.Rcv"])
def test_a_guard_is_found_whatever_way_the_manifest_spells_the_name(monkeypatch, raw):
    rep = _run(monkeypatch, {"receiver": [_c(raw, permission=DUMP)]})
    assert rep.exported_receivers == []
    assert rep.permission_guarded == [f"com.app.Rcv ({DUMP})"]


def test_a_relative_name_with_only_an_intent_filter_is_exported(monkeypatch):
    rep = _run(monkeypatch, {"receiver": [{"raw": ".Rcv", "attrs": {}, "filter": True}]})
    assert rep.exported_receivers == ["com.app.Rcv"]


def test_a_nested_package_name_is_found(monkeypatch):
    rep = _run(monkeypatch, {"service": [_c(".sub.Svc")]})
    assert rep.exported_services == ["com.app.sub.Svc"]


# --- how it is shown --------------------------------------------------------------

def test_the_html_report_lists_guarded_components_separately():
    from re_audit import html_report

    page = html_report.render({
        "path": "x.apk", "detected_type": "apk", "size_bytes": 1, "summary_findings": [], "findings": [],
        "sections": {"apk": {"package": "com.app", "exported_receivers": [],
                             "permission_guarded": [f"com.app.Rcv ({DUMP})"]}},
    })
    assert "guarded by a permission" in page and f"com.app.Rcv ({DUMP})" in page


def test_the_cli_names_guarded_components_and_prints_the_manifest_text_literally(monkeypatch, tmp_path):
    from click.testing import CliRunner

    from re_audit import cli

    hostile = "[bold red]x[/] (" + DUMP + ")"  # component names come from the (untrusted) manifest
    rep = apk_mod.ApkReport(
        package="com.app", version_name="1", min_sdk="21", target_sdk="34", debuggable=False,
        allow_backup=False, uses_cleartext_traffic=None, permissions=[], dangerous_permissions=[],
        exported_activities=[], exported_services=[], exported_receivers=[], exported_providers=[],
        is_signed=True, signature_names=[], permission_guarded=[hostile],
    )
    monkeypatch.setattr(apk_mod, "analyze", lambda path: rep)
    target = tmp_path / "x.apk"
    target.write_bytes(b"PK")
    result = CliRunner().invoke(cli.main, ["apk", str(target)])
    shown = " ".join(result.output.split())
    assert result.exit_code == 0
    assert "guarded by a permission (not flagged)" in shown
    assert hostile in shown
