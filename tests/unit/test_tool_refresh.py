"""Upstream tool lists are refreshed after boot.

The hub re-lists an upstream's tools when it sends
``notifications/tools/list_changed`` and, for upstreams that never do, every
``server.tool_refresh_s`` seconds. Added, gone and changed tools are applied
to the hub's registrations, and connected clients get a
``notifications/tools/list_changed`` of their own.
"""

from __future__ import annotations

import asyncio
import copy
import io
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from mcp_hub.audit import Audit
from mcp_hub.policy import HubConfig, Policy
from mcp_hub.server import Hub
from tests.unit.test_policy import MINIMAL


def _tool(name: str, description: str = "") -> dict[str, Any]:
    return {
        "name": name,
        "description": description or f"the {name} tool",
        "inputSchema": {"type": "object", "properties": {"x": {"type": "string"}}},
    }


class _ToolsFanout:
    """Duck-typed stdio fanout whose tool list the test can change."""

    def __init__(self, tools: list[dict[str, Any]]) -> None:
        self.mcp_name = "echo"
        self.identities = ("alice",)
        self.tools = tools
        self.fail: str | None = None  # "raise" or "error"
        self.lists = 0

    async def call(self, *, identity: str, request: dict[str, Any]) -> dict[str, Any]:
        rid = request.get("id")
        method = request["method"]
        if method == "tools/list":
            self.lists += 1
            if self.fail == "raise":
                raise RuntimeError("upstream down")
            if self.fail == "error":
                return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": "x"}}
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": copy.deepcopy(self.tools)}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "nope"}}


class _FakeSession:
    def __init__(self, *, broken: bool = False) -> None:
        self.notified = 0
        self.broken = broken

    async def send_tool_list_changed(self) -> None:
        if self.broken:
            raise RuntimeError("session gone")
        self.notified += 1


def _policy(server: dict[str, Any] | None = None) -> Policy:
    raw: dict[str, Any] = copy.deepcopy(MINIMAL)
    raw["mcps"] = {"echo": {"command": ["python", "echo.py"], "secret_env_name": "E"}}
    ident = raw["identities"]["ironclaw"]
    ident["allowed_tools"] = ["echo_*"]
    ident["secrets"] = {}
    raw["identities"] = {"alice": ident}
    if server is not None:
        raw["server"] = server
    return Policy(HubConfig.model_validate(raw))


def _hub(policy: Policy | None = None) -> Hub:
    return Hub(
        policy=policy or _policy(),
        secret_backend=MagicMock(),
        approver=MagicMock(),
        validator=MagicMock(),
        audit=Audit(sink=io.StringIO()),
        runtime_dir=Path("/tmp"),
    )


async def _booted(fanout: _ToolsFanout, policy: Policy | None = None) -> Hub:
    hub = _hub(policy)
    hub._fanouts["echo"] = fanout  # type: ignore[assignment]
    await hub._register_all()
    return hub


async def _tools(hub: Hub) -> dict[str, str]:
    return {name: t.description or "" for name, t in (await hub.mcp.get_tools()).items()}


def test_tool_refresh_setting_defaults_to_five_minutes() -> None:
    assert _policy().config.server.tool_refresh_s == 300
    assert _policy({"tool_refresh_s": 0}).config.server.tool_refresh_s == 0


async def test_refresh_adds_removes_and_updates_tools() -> None:
    fanout = _ToolsFanout([_tool("a"), _tool("b")])
    hub = await _booted(fanout)
    assert set(await _tools(hub)) == {"echo_a", "echo_b"}

    fanout.tools = [_tool("a", "new words"), _tool("c")]
    assert await hub.refresh_tools("echo") is True
    assert await _tools(hub) == {"echo_a": "new words", "echo_c": "the c tool"}

    # The refreshed tool still dispatches to the upstream.
    tool = (await hub.mcp.get_tools())["echo_c"]
    assert tool.parameters["properties"] == {"x": {"type": "string"}}


async def test_refresh_without_changes_reports_none() -> None:
    fanout = _ToolsFanout([_tool("a")])
    hub = await _booted(fanout)
    session = _FakeSession()
    hub._sessions.add(session)  # type: ignore[arg-type]
    assert await hub.refresh_tools("echo") is False
    assert session.notified == 0


@pytest.mark.parametrize("fail", ["raise", "error"])
async def test_failed_refresh_keeps_the_tools(fail: str) -> None:
    fanout = _ToolsFanout([_tool("a")])
    hub = await _booted(fanout)
    fanout.fail = fail
    assert await hub.refresh_tools("echo") is False
    assert set(await _tools(hub)) == {"echo_a"}


async def test_changed_tools_notify_connected_clients() -> None:
    fanout = _ToolsFanout([_tool("a")])
    hub = await _booted(fanout)
    live, broken = _FakeSession(), _FakeSession(broken=True)
    hub._sessions.add(live)  # type: ignore[arg-type]
    hub._sessions.add(broken)  # type: ignore[arg-type]

    fanout.tools = []
    assert await hub.refresh_tools("echo") is True
    assert live.notified == 1
    # A session that can't take it is dropped, and doesn't stop the others.
    assert broken not in hub._sessions  # type: ignore[comparison-overlap]


async def test_list_changed_notification_triggers_refresh() -> None:
    fanout = _ToolsFanout([_tool("a")])
    hub = await _booted(fanout)
    fanout.tools = [_tool("a"), _tool("b")]

    hub._on_upstream_notification("echo", {"method": "notifications/progress"})
    hub._on_upstream_notification("echo", {"method": "notifications/tools/list_changed"})
    await asyncio.gather(*hub._background)
    assert set(await _tools(hub)) == {"echo_a", "echo_b"}
    assert fanout.lists == 2  # boot + one refresh; progress was ignored


async def test_periodic_refresh_picks_up_changes() -> None:
    fanout = _ToolsFanout([_tool("a")])
    hub = await _booted(fanout, _policy({"tool_refresh_s": 0.01}))
    fanout.tools = [_tool("b")]
    task = asyncio.create_task(hub._refresh_loop())
    try:
        for _ in range(200):
            if set(await _tools(hub)) == {"echo_b"}:
                break
            await asyncio.sleep(0.01)
    finally:
        task.cancel()
    assert set(await _tools(hub)) == {"echo_b"}


async def test_justification_tracking_follows_refresh() -> None:
    raw: dict[str, Any] = copy.deepcopy(MINIMAL)
    raw["mcps"] = {"echo": {"command": ["python", "echo.py"], "secret_env_name": "E"}}
    ident = raw["identities"]["ironclaw"]
    ident["allowed_tools"] = ["echo_*"]
    ident["secrets"] = {}
    ident["hitl"] = {"defaults": "push-approve"}
    raw["identities"] = {"alice": ident}
    fanout = _ToolsFanout([_tool("a")])
    hub = await _booted(fanout, Policy(HubConfig.model_validate(raw)))
    assert hub.justification_tools == {"echo_a"}

    fanout.tools = [_tool("b")]
    await hub.refresh_tools("echo")
    assert hub.justification_tools == {"echo_b"}
