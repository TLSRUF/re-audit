"""Loopback-only HTTP server + page rendering for the audit dashboard.

Security posture (this tool's whole job is opening hostile files, so the page
that displays results is treated as a trust boundary too):

* binds 127.0.0.1 only, on an OS-chosen port;
* every run lives under an unguessable `/r/<token>/` path;
* the Host header must match our own address (blocks DNS-rebinding);
* the page ships a per-response CSP nonce: no external loads, no eval, only
  our own inline script, and it only ever fetches same-origin `state.json`;
* the state JSON embedded in a standalone snapshot is escaped so a hostile
  string can never terminate the surrounding <script> tag.
"""
from __future__ import annotations

import functools
import json
import re
import secrets
import sys
import threading
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

from .state import RunState

MAX_RUNS = 20  # finished runs are kept so their page can be re-opened/replayed

_ROUTE = re.compile(r"^/r/([A-Za-z0-9_-]{1,64})(?:/(state\.json)?)?$")
_STATE_TAG = '<script id="dash-state" type="application/json">__STATE__</script>'


@functools.lru_cache(maxsize=1)
def _template() -> str:
    return resources.files("re_audit.dash").joinpath("dash.html").read_text(encoding="utf-8")


def inline_json(obj: object) -> str:
    """JSON that is safe inside an HTML <script> element."""
    text = json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_snapshot(state: dict | None = None) -> str:
    """The dashboard page. With `state`, a self-contained replayable file."""
    page = _template().replace("__NONCE__", secrets.token_urlsafe(16))
    if state is not None:
        filled = '<script id="dash-state" type="application/json">' + inline_json(state) + "</script>"
        page = page.replace(_STATE_TAG, filled, 1)
    return page


class _Handler(BaseHTTPRequestHandler):
    server_version = "re-audit-dash"
    sys_version = ""
    timeout = 10  # drop idle/slow connections instead of pinning a thread

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass  # never write to stdout/stderr (stdout is the MCP channel)

    def _reply(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        self.wfile.write(body)

    def _text(self, code: int, message: str) -> None:
        self._reply(code, message.encode(), "text/plain; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        dash: DashServer = self.server.dash  # type: ignore[attr-defined]
        if self.headers.get("Host", "") not in dash.allowed_hosts:
            return self._text(403, "forbidden")
        match = _ROUTE.match(self.path.split("?", 1)[0])
        run = dash.get(match.group(1)) if match else None
        if run is None:
            return self._text(404, "not found")
        if match.group(2):
            body = json.dumps(run.snapshot(), ensure_ascii=True).encode()
            return self._reply(200, body, "application/json")
        self._reply(200, render_snapshot().encode(), "text/html; charset=utf-8")


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:  # type: ignore[override]
        # Browsers abort connections all the time; that is not worth a traceback.
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


class DashServer:
    def __init__(self, port: int = 0, max_runs: int = MAX_RUNS) -> None:
        self._httpd = _Server(("127.0.0.1", port), _Handler)
        self._httpd.dash = self  # type: ignore[attr-defined]
        self.port: int = self._httpd.server_address[1]
        self.allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        self._runs: OrderedDict[str, RunState] = OrderedDict()
        self._max_runs = max_runs
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self) -> "DashServer":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._httpd.serve_forever, kwargs={"poll_interval": 0.2},
                name="re-audit-dash", daemon=True,
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self._httpd.shutdown()
            self._thread.join(timeout=2)
            self._thread = None
        self._httpd.server_close()

    def register(self, run: RunState) -> RunState:
        with self._lock:
            self._runs[run.token] = run
            while len(self._runs) > self._max_runs:
                self._runs.popitem(last=False)
        return run

    def get(self, token: str) -> RunState | None:
        with self._lock:
            return self._runs.get(token)

    def url_for(self, run: RunState) -> str:
        return f"http://127.0.0.1:{self.port}/r/{run.token}/"


def audit_with_dashboard(path: str, server: DashServer | None = None, **kwargs) -> tuple[dict, RunState]:
    """`audit_file`, with its progress recorded in a RunState (and, when a
    server is given, viewable through it). Errors propagate unchanged."""
    run = RunState(path)
    if server is not None:
        server.register(run)
    return run.audit(path, **kwargs), run


_shared: DashServer | None = None
_shared_lock = threading.Lock()


def shared_server() -> DashServer:
    """One process-wide server (what the long-lived MCP process uses)."""
    global _shared
    with _shared_lock:
        if _shared is None:
            _shared = DashServer().start()
        return _shared


def stop_shared_server() -> None:
    global _shared
    with _shared_lock:
        if _shared is not None:
            _shared.stop()
            _shared = None
