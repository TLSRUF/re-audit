"""audit_file(on_event=...) -- the progress hook the dashboard is built on."""
import pytest

from re_audit import report as report_mod
from tests.fixtures.elf_builder import build_elf

# A plain text file: detected as "unknown" (so binary/apk are skipped), but
# it still has a hardcoded-secret pattern and a risky API name to find.
SAMPLE = b"config: AKIAIOSFODNN7EXAMPLE and a call to strcpy( and system( here\n"


def _collect(path, **kwargs):
    events = []
    report = report_mod.audit_file(str(path), on_event=events.append, **kwargs)
    return report, events


@pytest.fixture
def sample(tmp_path):
    p = tmp_path / "sample.txt"
    p.write_bytes(SAMPLE)
    return p


def test_every_pipeline_stage_is_reported_once_as_done_or_skipped(sample):
    _, events = _collect(sample)
    final = {}
    for ev in events:
        if ev["status"] in ("done", "failed", "skipped"):
            assert ev["stage"] not in final, f"{ev['stage']} finished twice"
            final[ev["stage"]] = ev["status"]
    assert set(final) == set(report_mod.STAGES)
    assert final["binary"] == "skipped" and final["apk"] == "skipped"
    assert all(final[s] == "done" for s in ("detect", "read", "strings", "secrets", "summary"))


def test_stage_starts_before_it_ends_and_timing_is_recorded(sample):
    _, events = _collect(sample)
    state = {}
    for ev in events:
        if ev["status"] == "running":
            state[ev["stage"]] = ev["t"]
        elif ev["status"] == "done":
            assert ev["stage"] in state, "done without a preceding running event"
            assert ev["ms"] >= 0
            assert ev["t"] >= state[ev["stage"]]


def test_finding_events_match_summary_findings_exactly(sample):
    report, events = _collect(sample)
    emitted = [ev["text"] for ev in events if ev["status"] == "finding"]
    assert sorted(emitted) == sorted(report["summary_findings"])
    assert len(emitted) >= 2  # the secret and the risky-API note


def test_summary_findings_keep_their_historical_order(sample):
    # secrets are reported before the strings note, even though the strings
    # finding is *announced* earlier (as soon as that stage ends).
    report, _ = _collect(sample)
    findings = report["summary_findings"]
    assert findings[0].startswith("HIGH: ") and "secret" in findings[0]
    assert findings[1].startswith("MEDIUM: references to risky")


def test_events_do_not_change_the_report(sample):
    plain = report_mod.audit_file(str(sample))
    with_events, _ = _collect(sample)
    assert plain == with_events


def test_a_failing_callback_never_breaks_the_audit(sample):
    def boom(_event):
        raise RuntimeError("dashboard bug")

    assert report_mod.audit_file(str(sample), on_event=boom) == report_mod.audit_file(str(sample))


def test_missing_file_reports_a_failed_detect_stage_then_raises(tmp_path):
    events = []
    with pytest.raises(FileNotFoundError):
        report_mod.audit_file(str(tmp_path / "nope.bin"), on_event=events.append)
    failed = [ev for ev in events if ev["status"] == "failed"]
    assert [ev["stage"] for ev in failed] == ["detect"]
    assert "No such file" in failed[0]["error"]


def test_elf_runs_the_binary_branch_and_skips_apk(tmp_path):
    p = tmp_path / "t.elf"
    p.write_bytes(build_elf(bind_now_tag=False, flags_1_now_bit=False))
    _, events = _collect(p)
    by = {(ev["stage"], ev["status"]): ev for ev in events}
    assert ("binary", "done") in by and ("apk", "skipped") in by
    assert ("binary", "skipped") not in by
    detail = by[("binary", "done")]["detail"]
    assert detail["mitigations"]["relro"] == "partial"
    assert "risky_imports" in detail
