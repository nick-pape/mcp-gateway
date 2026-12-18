"""End to end: an upstream's tool list changes after boot.

A real :class:`Hub` with a stdio fanout spawning ``tests/fakes/echo_mcp.py``
(its tools come from a file the test rewrites), served by uvicorn on a local
port, and real FastMCP clients. Checks that the hub declares
``tools.listChanged``, follows the upstream's ``list_changed``, tells its own
clients, and still curates the new list per identity.
"""

from __future__ import annotations

import asyncio
import io
import json
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import mcp.types
import pytest
import uvicorn
from fastmcp import Client
from fastmcp.client.messages import MessageHandler
from fastmcp.client.transports import StreamableHttpTransport

from mcp_hub.approvers.auto import AutoApprover
from mcp_hub.audit import Audit
from mcp_hub.auth import StaticTokenAuthenticator
from mcp_hub.policy import HubConfig, Policy
from mcp_hub.secrets.env import EnvSecretBackend
from mcp_hub.server import Hub

ECHO_MCP = Path(__file__).resolve().parents[1] / "fakes" / "echo_mcp.py"

pytestmark = pytest.mark.integration


def _tool(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "description": f"the {name} tool",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    }


def _policy(tools_file: Path) -> Policy:
    def identity(aud: str, uid: int, tools: list[str]) -> dict[str, Any]:
        return {
            "aud": aud,
            "uid_base": uid,
            "allowed_tools": tools,
            "secrets": {"echo": {"path": "unused", "field": "unused"}},
        }

    return Policy(
        HubConfig.model_validate(
            {
                "version": 1,
                "auth": {"mode": "static_token", "token_file": "/unused"},
                "secret_backend": {"name": "env"},
                "approver": {"name": "auto"},
                "mcps": {
                    "echo": {
                        "command": [sys.executable, str(ECHO_MCP)],
                        "secret_env_name": "ECHO_SECRET_FILE",
                        "extra_env": {"ECHO_TOOLS_FILE": str(tools_file)},
                    }
                },
                "identities": {
                    "alice": identity("mcp-alice", 1001, ["echo_*"]),
                    "bob": identity("mcp-bob", 1002, ["echo_echo"]),
                },
            }
        )
    )


@asynccontextmanager
async def _served_hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[tuple[Hub, str]]:
    monkeypatch.setenv("ECHO_ALICE", "alice-secret")
    monkeypatch.setenv("ECHO_BOB", "bob-secret")
    monkeypatch.setenv("MCP_HUB_CONFIG", str(tmp_path / "policy.yaml"))
    tools_file = tmp_path / "tools.json"
    tools_file.write_text(json.dumps([_tool("echo")]))
    hub = Hub(
        policy=_policy(tools_file),
        secret_backend=EnvSecretBackend(),
        approver=AutoApprover(),
        validator=StaticTokenAuthenticator(
            token_to_identity={"tok-alice": "alice", "tok-bob": "bob"}
        ),
        audit=Audit(sink=io.StringIO()),
        runtime_dir=tmp_path,
    )
    await hub.start()
    server = uvicorn.Server(
        uvicorn.Config(hub.mcp.http_app(path="/mcp"), host="127.0.0.1", port=0, log_level="warning")
    )
    serving = asyncio.create_task(server.serve())
    try:
        while not server.started:  # noqa: ASYNC110 (uvicorn has no started event)
            await asyncio.sleep(0.01)
        port = server.servers[0].sockets[0].getsockname()[1]
        yield hub, f"http://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        await serving
        await hub.close()


class _ListChanged(MessageHandler):
    def __init__(self) -> None:
        self.event = asyncio.Event()

    async def on_tool_list_changed(self, message: mcp.types.ToolListChangedNotification) -> None:
        self.event.set()


def _client(url: str, token: str, handler: MessageHandler | None = None) -> Client[Any]:
    transport = StreamableHttpTransport(url, headers={"Authorization": f"Bearer {token}"})
    return Client(transport, message_handler=handler)


async def test_upstream_tool_changes_reach_clients_curated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _served_hub(tmp_path, monkeypatch) as (hub, url):
        changed = _ListChanged()
        async with _client(url, "tok-alice", changed) as alice, _client(url, "tok-bob") as bob:
            caps = alice.initialize_result.capabilities
            assert caps.tools is not None and caps.tools.listChanged is True
            assert [t.name for t in await alice.list_tools()] == ["echo_echo"]

            # The upstream gains a tool and says so mid-call.
            (tmp_path / "tools.json").write_text(json.dumps([_tool("echo"), _tool("extra")]))
            await alice.call_tool("echo_echo", {"text": "__list_changed__"})
            await asyncio.wait_for(changed.event.wait(), timeout=10)

            assert sorted(t.name for t in await alice.list_tools()) == ["echo_echo", "echo_extra"]
            # Curation applies to the new tool: bob isn't allowed it.
            assert [t.name for t in await bob.list_tools()] == ["echo_echo"]
            # It dispatches to the upstream (which only implements `echo`).
            result = await alice.call_tool("echo_extra", {"text": "hi"}, raise_on_error=False)
            assert "unknown tool: 'extra'" in str(result.content)

            # The upstream drops it without a word: the poll catches it.
            changed.event.clear()
            (tmp_path / "tools.json").write_text(json.dumps([_tool("echo")]))
            assert await hub.refresh_tools("echo") is True
            await asyncio.wait_for(changed.event.wait(), timeout=10)
            assert [t.name for t in await alice.list_tools()] == ["echo_echo"]
