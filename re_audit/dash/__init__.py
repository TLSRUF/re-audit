"""Opt-in browser dashboard that shows an audit run stage by stage.

Nothing here is imported unless the dashboard is requested (`re-audit scan
--dash`, or `full_audit(dashboard=True)` over MCP), so the default scan path
is unchanged and never opens a socket.
"""
from .server import (
    DashServer,
    audit_with_dashboard,
    render_snapshot,
    shared_server,
    stop_shared_server,
)
from .state import RunState

__all__ = [
    "DashServer",
    "RunState",
    "audit_with_dashboard",
    "render_snapshot",
    "shared_server",
    "stop_shared_server",
]
