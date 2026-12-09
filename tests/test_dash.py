"""Browser dashboard: run state, the loopback server, the page, CLI and MCP wiring."""
import http.client
import json
import re
import subprocess
import sys

import pytest
from click.testing import CliRunner

from re_audit import cli, mcp_server
from re_audit import dash
from re_audit.dash import server as server_mod
from re_audit.dash import state as state_mod

SECRET = "AKIAIOSFODNN7EXAMPLE"
SAMPLE = f"config: {SECRET} and a call to strcpy( and system( here\n".encode()


@pytest.fixture
def sample(tmp_path):
    p = tmp_path / "sample.txt"
    p.write_bytes(SAMPLE)
    return p


@pytest.fixture
def srv():
    s = dash.DashServer().start()
    yield s
    s.stop()


def _get(port, path, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest("GET", path, skip_host=True)
        conn.putheader("Host", f"127.0.0.1:{port}" if host is None else host)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


# --------------------------------------------------------------- run state
def test_run_state_records_a_finished_audit(sample):
    run = state_mod.RunState(str(sample))
    report = run.audit(str(sample))
    snap = run.snapshot()
    assert snap["status"] == "done" and snap["target"] == "sample.txt"
    assert snap["type"] == "unknown"
    by = {s["id"]: s for s in snap["stages"]}
    assert [s["id"] for s in snap["stages"]] == list(state_mod.STAGES)
    assert by["binary"]["status"] == "skipped" and by["apk"]["status"] == "skipped"
    assert by["secrets"]["status"] == "done" and by["secrets"]["ms"] >= 0
    assert snap["totals"]["findings"] == len(report["summary_findings"])
    assert snap["totals"]["by_sev"]["HIGH"] == 1
    assert {c["id"]: c["state"] for c in by["secrets"]["checks"]}["patterns"] == "bad"


def test_state_never_carries_matched_secret_values(sample):
    run = state_mod.RunState(str(sample))
    run.audit(str(sample))
    assert SECRET not in json.dumps(run.snapshot())


def test_failed_run_marks_the_stage_and_skips_the_rest(tmp_path):
    run = state_mod.RunState(str(tmp_path / "missing.bin"))
    with pytest.raises(FileNotFoundError):
        run.audit(str(tmp_path / "missing.bin"))
    snap = run.snapshot()
    assert snap["status"] == "failed" and "No such file" in snap["error"]
    statuses = {s["id"]: s["status"] for s in snap["stages"]}
    assert statuses["detect"] == "failed"
    assert all(v == "skipped" for k, v in statuses.items() if k != "detect")


def test_findings_are_capped(tmp_path):
    run = state_mod.RunState(str(tmp_path / "x"))
    for i in range(state_mod.MAX_FINDINGS + 100):
        run.on_event({"stage": "strings", "status": "finding", "t": 1.0, "text": f"LOW: n{i}"})
    assert len(run.snapshot()["findings"]) == state_mod.MAX_FINDINGS


def test_unknown_stage_or_garbage_events_are_ignored(tmp_path):
    run = state_mod.RunState(str(tmp_path / "x"))
    run.on_event({"stage": "nope", "status": "done"})
    run.on_event("not a dict")
    run.on_event({"stage": "detect", "status": "weird"})
    assert run.snapshot()["stages"][0]["status"] == "pending"


def test_clean_strips_control_and_bidi_characters():
    out = state_mod.clean("a\x00b‮evil\n\tc​")
    assert "\x00" not in out and "‮" not in out and "​" not in out
    assert out == "abevil c"


def test_clean_truncates_and_bounds_work():
    out = state_mod.clean("x" * 10_000, 50)
    assert len(out) == 50 and out.endswith("…")


def test_checks_classify_binary_mitigations():
    checks = state_mod.build_checks(
        "binary",
        {"mitigations": {"nx": True, "relro": "partial", "stack_canary": False, "cfg": None}, "risky_imports": 2},
    )
    by = {c["id"]: c["state"] for c in checks}
    assert by == {"nx": "ok", "relro": "note", "stack_canary": "bad", "risky_imports": "bad"}


def test_binary_note_drops_the_lief_enum_prefix():
    assert state_mod.build_note("binary", {"format": "PE", "arch": "MACHINE_TYPES.AMD64"}) == "PE AMD64"


def test_hostile_strings_are_sanitised_in_the_state(tmp_path):
    run = state_mod.RunState(str(tmp_path / "x"))
    run.on_event({"stage": "apk", "status": "done", "t": 1.0, "ms": 1.0,
                  "detail": {"package": "com.evil‮</script>\x00"}})
    note = run.snapshot()["stages"][5]["note"]
    assert "‮" not in note and "\x00" not in note


# ---------------------------------------------------------------- the page
def test_page_template_has_no_dangerous_constructs():
    page = server_mod._template()
    assert "innerHTML" not in page and "outerHTML" not in page
    assert "eval(" not in page and "document.write" not in page
    assert "<script src" not in page and "http://" not in page and "https://" not in page
    assert "default-src 'none'" in page and "connect-src 'self'" in page


def test_snapshot_cannot_break_out_of_its_script_tag():
    evil = "</script><script>alert(1)</script><!--"
    page = dash.render_snapshot({"target": evil, "stages": [], "findings": []})
    assert "</script><script>alert(1)" not in page
    m = re.search(r'<script id="dash-state" type="application/json">(.*?)</script>', page, re.S)
    assert m and json.loads(m.group(1))["target"] == evil


def test_each_render_gets_a_fresh_csp_nonce():
    a, b = dash.render_snapshot(), dash.render_snapshot()
    assert "__NONCE__" not in a
    nonce = re.search(r"script-src 'nonce-([^']+)'", a).group(1)
    assert f'<script nonce="{nonce}">' in a and f'<style nonce="{nonce}">' in a
    assert nonce not in b


# --------------------------------------------------------------- the server
def test_server_serves_page_and_state_for_a_run(srv, sample):
    _, run = dash.audit_with_dashboard(str(sample), srv)
    url = srv.url_for(run)
    assert url.startswith("http://127.0.0.1:") and run.token in url
    for path in (f"/r/{run.token}/", f"/r/{run.token}"):
        status, headers, body = _get(srv.port, path)
        assert status == 200 and headers["content-type"].startswith("text/html")
        assert b"Content-Security-Policy" in body
        assert headers["x-content-type-options"] == "nosniff" and headers["x-frame-options"] == "DENY"
        assert headers["cache-control"] == "no-store"
    status, headers, body = _get(srv.port, f"/r/{run.token}/state.json")
    assert status == 200 and headers["content-type"] == "application/json"
    assert json.loads(body)["status"] == "done"
    assert "access-control-allow-origin" not in headers   # not readable cross-origin


@pytest.mark.parametrize("path", ["/", "/r/", "/r/nope/", "/r/nope/state.json", "/state.json", "/r/../x", "/etc/passwd"])
def test_unknown_paths_and_tokens_are_404(srv, sample, path):
    dash.audit_with_dashboard(str(sample), srv)
    assert _get(srv.port, path)[0] == 404


def test_foreign_host_header_is_rejected(srv, sample):
    _, run = dash.audit_with_dashboard(str(sample), srv)
    for host in ("evil.example", f"evil.example:{srv.port}", ""):
        assert _get(srv.port, f"/r/{run.token}/state.json", host=host)[0] == 403
    assert _get(srv.port, f"/r/{run.token}/state.json", host=f"localhost:{srv.port}")[0] == 200


def test_server_only_listens_on_loopback(srv):
    assert srv._httpd.server_address[0] == "127.0.0.1"


def test_oldest_runs_are_evicted(sample):
    s = dash.DashServer(max_runs=2).start()
    try:
        runs = [dash.audit_with_dashboard(str(sample), s)[1] for _ in range(3)]
        assert s.get(runs[0].token) is None
        assert s.get(runs[1].token) is runs[1] and s.get(runs[2].token) is runs[2]
    finally:
        s.stop()


def test_a_run_in_progress_is_served_as_running(srv, tmp_path):
    run = state_mod.RunState(str(tmp_path / "x"))
    srv.register(run)
    run.on_event({"stage": "detect", "status": "running", "t": 1.0})
    snap = json.loads(_get(srv.port, f"/r/{run.token}/state.json")[2])
    assert snap["status"] == "running" and snap["stages"][0]["status"] == "running"


# ---------------------------------------------------------------- CLI / MCP
def test_cli_dash_snapshot_writes_a_replayable_file(sample, tmp_path):
    out = tmp_path / "snap.html"
    result = CliRunner().invoke(cli.main, ["scan", str(sample), "--dash-snapshot", str(out)])
    assert result.exit_code == 0, result.output
    page = out.read_text(encoding="utf-8")
    m = re.search(r'<script id="dash-state" type="application/json">(\{.*?\})</script>', page, re.S)
    assert m, "state was not inlined"
    state = json.loads(m.group(1))
    assert state["status"] == "done" and state["target"] == "sample.txt"


def test_cli_dash_serves_and_prints_url_then_stops(sample, monkeypatch):
    monkeypatch.setattr(cli, "_hold_open", lambda: None)   # don't block the test on Ctrl-C
    result = CliRunner().invoke(cli.main, ["scan", str(sample), "--dash"])
    assert result.exit_code == 0, result.output
    assert "Dashboard: http://127.0.0.1:" in result.output


def test_default_paths_never_import_the_dashboard(sample):
    # Fresh interpreter: a plain CLI scan and a plain MCP full_audit must not
    # pull in (let alone start) the dashboard server.
    code = (
        "import sys\n"
        "from click.testing import CliRunner\n"
        "from re_audit import cli, mcp_server\n"
        "r = CliRunner().invoke(cli.main, ['scan', sys.argv[1]])\n"
        "assert r.exit_code == 0, r.output\n"
        "mcp_server.full_audit(sys.argv[1])\n"
        "bad = [m for m in sys.modules if m.startswith('re_audit.dash')]\n"
        "assert not bad, bad\n"
    )
    subprocess.run([sys.executable, "-c", code, str(sample)], check=True, timeout=120)


def test_mcp_full_audit_dashboard_is_opt_in(sample):
    try:
        plain = mcp_server.full_audit(str(sample))
        assert "dashboard_url" not in plain
        with_dash = mcp_server.full_audit(str(sample), dashboard=True)
        assert with_dash["summary_findings"] == plain["summary_findings"]
        url = with_dash["dashboard_url"]
        port = int(re.match(r"http://127\.0\.0\.1:(\d+)/r/", url).group(1))
        assert _get(port, url.split(str(port))[1])[0] == 200
    finally:
        dash.stop_shared_server()


def test_mcp_still_exposes_exactly_six_tools():
    assert len(mcp_server.mcp._tool_manager._tools) == 6
