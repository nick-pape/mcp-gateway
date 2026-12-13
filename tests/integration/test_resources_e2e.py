"""End to end: resources through the real hub over Streamable HTTP.

A real :class:`Hub` with a stdio fanout spawning ``tests/fakes/echo_mcp.py``
(one child per identity), static-token inbound auth, and a real FastMCP
client talking to the hub's ASGI app. Checks list → read → denied for an
identity without ``allowed_resources``.
"""

from __future__ import annotations

import base64
import io
import json
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from mcp import McpError
from mcp.types import BlobResourceContents, TextResourceContents

from mcp_hub.approvers.auto import AutoApprover
from mcp_hub.audit import Audit
from mcp_hub.auth import StaticTokenAuthenticator
from mcp_hub.policy import HubConfig, Policy
from mcp_hub.secrets.env import EnvSecretBackend
from mcp_hub.server import Hub
from tests.fakes.echo_mcp import LOGO_BYTES

ECHO_MCP = Path(__file__).resolve().parents[1] / "fakes" / "echo_mcp.py"

pytestmark = pytest.mark.integration


def _policy() -> Policy:
    def identity(aud: str, uid: int, resources: list[str]) -> dict[str, Any]:
        out: dict[str, Any] = {
            "aud": aud,
            "uid_base": uid,
            "allowed_tools": ["echo_*"],
            "secrets": {"echo": {"path": "unused", "field": "unused"}},
        }
        if resources:
            out["allowed_resources"] = resources
        return out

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
                    }
                },
                "identities": {
                    "alice": identity("mcp-alice", 1001, ["echo+*"]),
                    "bob": identity("mcp-bob", 1002, []),
                },
            }
        )
    )


@asynccontextmanager
async def _running_hub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[tuple[Hub, io.StringIO]]:
    monkeypatch.setenv("ECHO_ALICE", "alice-secret")
    monkeypatch.setenv("ECHO_BOB", "bob-secret")
    # No boot-time hub JWT on this machine.
    monkeypatch.setenv("MCP_HUB_CONFIG", str(tmp_path / "policy.yaml"))
    sink = io.StringIO()
    hub = Hub(
        policy=_policy(),
        secret_backend=EnvSecretBackend(),
        approver=AutoApprover(),
        validator=StaticTokenAuthenticator(
            token_to_identity={"tok-alice": "alice", "tok-bob": "bob"}
        ),
        audit=Audit(sink=sink),
        runtime_dir=tmp_path,
    )
    await hub.start()
    try:
        yield hub, sink
    finally:
        await hub.close()


@asynccontextmanager
async def _client(hub: Hub, token: str) -> AsyncIterator[Client[Any]]:
    app = hub.mcp.http_app(path="/mcp")

    def factory(**kwargs: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), **kwargs)

    transport = StreamableHttpTransport(
        "http://hub/mcp",
        headers={"Authorization": f"Bearer {token}"},
        httpx_client_factory=cast(Any, factory),
    )
    async with app.router.lifespan_context(app), Client(transport) as client:
        yield client


async def test_resources_list_read_and_deny(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (hub, sink):
        async with _client(hub, "tok-alice") as alice:
            listed = {str(r.uri): r for r in await alice.list_resources()}
            assert set(listed) == {
                "echo+echo://static/greeting",
                "echo+echo://static/logo",
                "echo+echo://client/initialize",
            }
            assert listed["echo+echo://static/logo"].mimeType == "image/png"
            templates = await alice.list_resource_templates()
            assert [t.uriTemplate for t in templates] == ["echo+echo://user/{name}"]

            # Static text resource, read as alice (her own child + secret).
            (greeting,) = await alice.read_resource("echo+echo://static/greeting")
            assert isinstance(greeting, TextResourceContents)
            assert greeting.text == "hello|secret:alice-secret"

            # Blob + text in one read come back unchanged, in order.
            blob, caption = await alice.read_resource("echo+echo://static/logo")
            assert isinstance(blob, BlobResourceContents)
            assert blob.mimeType == "image/png"
            assert base64.b64decode(blob.blob) == LOGO_BYTES
            assert isinstance(caption, TextResourceContents)
            assert caption.text == "caption"

            # Template read: the upstream gets its own URI back.
            (user,) = await alice.read_resource("echo+echo://user/nick")
            assert isinstance(user, TextResourceContents)
            assert json.loads(user.text) == {"name": "nick", "secret": "alice-secret"}

            # The fanout declared resources in its initialize.
            (init,) = await alice.read_resource("echo+echo://client/initialize")
            assert isinstance(init, TextResourceContents)
            assert "resources" in json.loads(init.text)["capabilities"]

            # Tools still work next to resources.
            result = await alice.call_tool("echo_echo", {"text": "hi"})
            assert result.content[0].text == "echo:hi|secret:alice-secret"  # type: ignore[union-attr]

        async with _client(hub, "tok-bob") as bob:
            assert await bob.list_resources() == []
            assert await bob.list_resource_templates() == []
            with pytest.raises(McpError, match="POLICY_REJECTED"):
                await bob.read_resource("echo+echo://static/greeting")
            with pytest.raises(McpError, match="POLICY_REJECTED"):
                await bob.read_resource("echo+echo://user/nick")
            # Bob's tools are unaffected (as bob: his own child and secret).
            result = await bob.call_tool("echo_echo", {"text": "hi"})
            assert result.content[0].text == "echo:hi|secret:bob-secret"  # type: ignore[union-attr]

    lines = [json.loads(line) for line in sink.getvalue().splitlines()]
    reads = [line for line in lines if line["method"] == "resources/read"]
    assert {(r["identity"], r["status"]) for r in reads} == {
        ("alice", "ok"),
        ("bob", "error"),
    }
    assert all(r["uri"].startswith("echo+") for r in reads)
    assert "alice-secret" not in sink.getvalue()
