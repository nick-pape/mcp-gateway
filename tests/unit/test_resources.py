"""Read-only resource proxying: hub URIs, policy, registration, reads.

The hub lists each upstream's resources and resource templates under hub
URIs ``<mcp>+<upstream-uri>`` and forwards ``resources/read`` with the
original upstream URI, as the caller's identity. ``allowed_resources``
globs (matched against hub URIs) decide who sees and reads what.
"""

from __future__ import annotations

import base64
import copy
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast
from unittest.mock import MagicMock

import pytest
from mcp import McpError
from mcp.server.lowlevel.helper_types import ReadResourceContents
from pydantic import AnyUrl

from mcp_hub.audit import Audit
from mcp_hub.middleware import (
    AuditMiddleware,
    ResourceReadMiddleware,
    ToolCurationMiddleware,
)
from mcp_hub.policy import HubConfig, IdentityPolicy, Policy, PolicyError
from mcp_hub.resources import (
    ResourceRoute,
    contents_from_upstream,
    from_hub_uri,
    to_hub_uri,
    uri_template_matches,
)
from mcp_hub.server import Hub
from tests.unit.test_policy import MINIMAL

# ---------------------------------------------------------------------------
# Hub URI scheme
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mcp", "upstream"),
    [
        ("heb", "heb://cart"),
        ("vikunja", "todos://view{?person}"),
        ("paperless-gpt", "file:///docs/a%20b.pdf"),
        ("git", "git+ssh://host/repo"),  # a '+' in the upstream scheme
        ("echo", "urn:isbn:123"),
    ],
)
def test_hub_uri_round_trip(mcp: str, upstream: str) -> None:
    hub = to_hub_uri(mcp, upstream)
    assert hub == f"{mcp}+{upstream}"
    assert from_hub_uri(hub) == (mcp, upstream)


def test_hub_uri_is_a_valid_uri() -> None:
    # The hub URI is what clients see and send back; it must survive
    # pydantic's URL parsing unchanged.
    assert str(AnyUrl(to_hub_uri("heb", "heb://cart"))) == "heb+heb://cart"


def test_from_hub_uri_rejects_unprefixed() -> None:
    with pytest.raises(ValueError, match="not a hub resource URI"):
        from_hub_uri("heb://cart")


@pytest.mark.parametrize(
    ("template", "uri", "expected"),
    [
        ("echo://user/{name}", "echo://user/nick", True),
        ("echo://user/{name}", "echo://user/nick/extra", False),
        ("echo://user/{name}", "echo://other/nick", False),
        ("todos://view{?person}", "todos://view", True),
        ("todos://view{?person}", "todos://view?person=nick", True),
        ("todos://view{?person,limit}", "todos://view?person=nick&limit=3", True),
        ("files://{+path}", "files://a/b/c.txt", True),
        ("files://root{/dir*}", "files://root/a/b", True),
        ("docs://{id}{#section}", "docs://42#intro", True),
        ("echo://user/{name}", "echo://user/", True),  # empty expansion is legal
    ],
)
def test_uri_template_matches(template: str, uri: str, expected: bool) -> None:
    assert uri_template_matches(template, uri) is expected


# ---------------------------------------------------------------------------
# Upstream contents → hub contents
# ---------------------------------------------------------------------------


def test_contents_from_upstream_text_and_blob() -> None:
    blob = b"\x89PNG\r\n\x1a\n"
    contents = contents_from_upstream(
        {
            "contents": [
                {"uri": "x://a", "mimeType": "text/markdown", "text": "# hi"},
                {
                    "uri": "x://a",
                    "mimeType": "image/png",
                    "blob": base64.b64encode(blob).decode(),
                },
            ]
        }
    )
    assert contents == [
        ReadResourceContents(content="# hi", mime_type="text/markdown"),
        ReadResourceContents(content=blob, mime_type="image/png"),
    ]


def test_contents_from_upstream_keeps_missing_mime_type_unset() -> None:
    (only,) = contents_from_upstream({"contents": [{"uri": "x://a", "text": "t"}]})
    assert only == ReadResourceContents(content="t", mime_type=None)


def test_contents_from_upstream_rejects_garbage() -> None:
    with pytest.raises(ValueError, match="malformed"):
        contents_from_upstream({"contents": [{"uri": "x://a"}]})


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


def _policy_with(resources: dict[str, list[str]]) -> Policy:
    raw: dict[str, Any] = copy.deepcopy(MINIMAL)
    raw["mcps"]["echo"] = {
        "command": ["python", "echo.py"],
        "secret_env_name": "ECHO_SECRET_FILE",
    }
    base = raw["identities"]["ironclaw"]
    raw["identities"] = {}
    for name, globs in resources.items():
        ident = copy.deepcopy(base)
        ident["aud"] = f"mcp-{name}"
        if globs:
            ident["allowed_resources"] = globs
        raw["identities"][name] = ident
    return Policy(HubConfig.model_validate(raw))


def test_allowed_resources_defaults_to_none() -> None:
    p = IdentityPolicy(aud="mcp-x", uid_base=1001, allowed_tools=["outline_*"])
    assert p.allowed_resources == []
    policy = _policy_with({"alice": []})
    assert not policy.is_resource_allowed("alice", "echo+echo://static/greeting")


def test_allowed_resources_globs_match_hub_uris() -> None:
    policy = _policy_with({"alice": ["echo+*"], "bob": ["echo+echo://static/greeting"]})
    assert policy.is_resource_allowed("alice", "echo+echo://static/logo")
    assert policy.is_resource_allowed("alice", "echo+echo://user/{name}")
    assert policy.is_resource_allowed("bob", "echo+echo://static/greeting")
    assert not policy.is_resource_allowed("bob", "echo+echo://static/logo")
    # A glob never matches another MCP's resources.
    assert not policy.is_resource_allowed("alice", "technitium+echo://static/logo")


def test_allowed_resources_glob_must_name_a_known_mcp() -> None:
    with pytest.raises(PolicyError, match="allowed_resources"):
        _policy_with({"alice": ["nope+*"]})


def test_mcp_names_must_not_contain_plus() -> None:
    raw: dict[str, Any] = copy.deepcopy(MINIMAL)
    raw["mcps"]["a+b"] = raw["mcps"]["technitium"]
    with pytest.raises(ValueError, match=r"'\+'"):
        HubConfig.model_validate(raw)


def test_mcp_name_for_resource() -> None:
    policy = _policy_with({"alice": []})
    assert policy.mcp_name_for_resource("echo+echo://static/logo") == "echo"


# ---------------------------------------------------------------------------
# Hub: registration at boot and forwarding reads
# ---------------------------------------------------------------------------


class _ResourceFanout:
    """Duck-typed stdio fanout answering the resources/* methods."""

    def __init__(
        self,
        mcp_name: str = "echo",
        *,
        identities: tuple[str, ...] = ("alice", "bob"),
        unsupported: bool = False,
        raises: bool = False,
        pages: bool = False,
    ) -> None:
        self.mcp_name = mcp_name
        self.identities = identities
        self.unsupported = unsupported
        self.raises = raises
        self.pages = pages
        self.requests: list[tuple[str, dict[str, Any]]] = []

    async def call(self, *, identity: str, request: dict[str, Any]) -> dict[str, Any]:
        self.requests.append((identity, request))
        method = request["method"]
        rid = request.get("id")
        if method.startswith("resources/") and self.raises:
            raise RuntimeError("upstream exploded")
        if method.startswith("resources/") and self.unsupported:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "nope"}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": []}}
        if method == "resources/list":
            cursor = (request.get("params") or {}).get("cursor")
            first = {
                "uri": "echo://static/greeting",
                "name": "greeting",
                "description": "hello",
                "mimeType": "text/plain",
            }
            second = {"uri": "echo://static/logo", "name": "logo", "mimeType": "image/png"}
            if self.pages and cursor is None:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"resources": [first], "nextCursor": "p2"},
                }
            if self.pages:
                return {"jsonrpc": "2.0", "id": rid, "result": {"resources": [second]}}
            return {"jsonrpc": "2.0", "id": rid, "result": {"resources": [first, second]}}
        if method == "resources/templates/list":
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "resourceTemplates": [
                        {
                            "uriTemplate": "echo://user/{name}",
                            "name": "user",
                            "description": "a user",
                            "mimeType": "application/json",
                        }
                    ]
                },
            }
        if method == "resources/read":
            uri = request["params"]["uri"]
            if uri == "echo://missing":
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32002, "message": "Resource not found"},
                }
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "contents": [
                        {"uri": uri, "mimeType": "text/plain", "text": f"{uri}|{identity}"}
                    ]
                },
            }
        raise AssertionError(f"unexpected method {method}")


def _hub(policy: Policy) -> Hub:
    return Hub(
        policy=policy,
        secret_backend=MagicMock(),
        approver=MagicMock(),
        validator=MagicMock(),
        audit=Audit(sink=io.StringIO()),
        runtime_dir=Path("/tmp"),
    )


@pytest.fixture
def policy() -> Policy:
    return _policy_with({"alice": ["echo+*"], "bob": []})


async def test_register_resources_lists_under_hub_uris(policy: Policy) -> None:
    hub = _hub(policy)
    fanout = _ResourceFanout()
    await hub._register_resources("echo", fanout, {})  # type: ignore[arg-type]

    resources = await hub.mcp.get_resources()
    assert set(resources) == {"echo+echo://static/greeting", "echo+echo://static/logo"}
    greeting = resources["echo+echo://static/greeting"]
    assert greeting.name == "greeting"
    assert greeting.description == "hello"
    assert greeting.mime_type == "text/plain"
    assert resources["echo+echo://static/logo"].mime_type == "image/png"

    templates = await hub.mcp.get_resource_templates()
    assert set(templates) == {"echo+echo://user/{name}"}
    user = templates["echo+echo://user/{name}"]
    assert (user.name, user.description, user.mime_type) == (
        "user",
        "a user",
        "application/json",
    )
    # Discovery ran as the fanout's first identity.
    assert {identity for identity, _ in fanout.requests} == {"alice"}


async def test_register_resources_follows_pagination(policy: Policy) -> None:
    hub = _hub(policy)
    await hub._register_resources("echo", _ResourceFanout(pages=True), {})  # type: ignore[arg-type]
    assert set(await hub.mcp.get_resources()) == {
        "echo+echo://static/greeting",
        "echo+echo://static/logo",
    }


@pytest.mark.parametrize("kind", ["unsupported", "raises"])
async def test_upstream_without_resources_has_none(policy: Policy, kind: str) -> None:
    hub = _hub(policy)
    fanout = _ResourceFanout(**cast(Any, {kind: True}))
    await hub._register_resources("echo", fanout, {})  # type: ignore[arg-type]
    assert await hub.mcp.get_resources() == {}
    assert await hub.mcp.get_resource_templates() == {}


async def test_resolve_static_and_template(policy: Policy) -> None:
    hub = _hub(policy)
    await hub._register_resources("echo", _ResourceFanout(), {})  # type: ignore[arg-type]

    assert hub.resolve_resource("echo+echo://static/greeting") == ResourceRoute(
        mcp_name="echo",
        upstream_uri="echo://static/greeting",
        policy_names=("echo+echo://static/greeting",),
    )
    assert hub.resolve_resource("echo+echo://user/nick") == ResourceRoute(
        mcp_name="echo",
        upstream_uri="echo://user/nick",
        policy_names=("echo+echo://user/nick", "echo+echo://user/{name}"),
    )
    assert hub.resolve_resource("echo+echo://nothing/here") is None
    assert hub.resolve_resource("unknown+echo://static/greeting") is None
    assert hub.resolve_resource("echo://static/greeting") is None


async def test_read_forwards_upstream_uri_as_caller(policy: Policy) -> None:
    hub = _hub(policy)
    fanout = _ResourceFanout()
    hub._fanouts["echo"] = fanout  # type: ignore[assignment]
    await hub._register_resources("echo", fanout, {})  # type: ignore[arg-type]
    fanout.requests.clear()

    route = hub.resolve_resource("echo+echo://user/nick")
    assert route is not None
    contents = await hub.read_resource(route, identity="bob", request_context={})

    assert contents == [
        ReadResourceContents(content="echo://user/nick|bob", mime_type="text/plain")
    ]
    ((identity, request),) = fanout.requests
    assert identity == "bob"
    assert request["method"] == "resources/read"
    assert request["params"] == {"uri": "echo://user/nick"}


async def test_read_upstream_error_raises_mcp_error(policy: Policy) -> None:
    hub = _hub(policy)
    fanout = _ResourceFanout()
    hub._fanouts["echo"] = fanout  # type: ignore[assignment]
    route = ResourceRoute("echo", "echo://missing", ("echo+echo://missing",))
    with pytest.raises(McpError, match="Resource not found") as info:
        await hub.read_resource(route, identity="alice", request_context={})
    assert info.value.error.code == -32002


# ---------------------------------------------------------------------------
# Middleware: list filtering, read gate, audit
# ---------------------------------------------------------------------------


@dataclass
class _StubFastMCPContext:
    state: dict[str, Any] = field(default_factory=dict)

    def set_state(self, key: str, value: Any) -> None:
        self.state[key] = value

    def get_state(self, key: str) -> Any:
        return self.state.get(key)


@dataclass
class _StubReadParams:
    uri: str


@dataclass
class _StubMiddlewareContext:
    fastmcp_context: _StubFastMCPContext
    message: Any = None
    method: str | None = None


def _ctx(identity: str | None, message: Any = None) -> _StubMiddlewareContext:
    fc = _StubFastMCPContext()
    if identity is not None:
        fc.set_state("identity", identity)
        fc.set_state("request_id", "req-1")
        fc.set_state("bearer_token", f"jwt-{identity}")
    return _StubMiddlewareContext(fastmcp_context=fc, message=message)


@dataclass
class _StubResource:
    key: str


async def _no_next(_: Any) -> Any:
    raise AssertionError("call_next must not be reached")


async def test_list_resources_filtered_per_identity() -> None:
    policy = _policy_with({"alice": ["echo+echo://static/*"], "bob": []})
    mw = ToolCurationMiddleware(policy)
    upstream = [
        _StubResource("echo+echo://static/greeting"),
        _StubResource("echo+echo://private/diary"),
    ]

    async def call_next(_: Any) -> list[_StubResource]:
        return upstream

    alice = await mw.on_list_resources(_ctx("alice"), call_next)  # type: ignore[arg-type]
    assert [r.key for r in alice] == ["echo+echo://static/greeting"]
    assert await mw.on_list_resources(_ctx("bob"), call_next) == []  # type: ignore[arg-type]
    assert await mw.on_list_resources(_ctx(None), call_next) == []  # type: ignore[arg-type]


async def test_list_resource_templates_filtered_per_identity() -> None:
    policy = _policy_with({"alice": ["echo+echo://user/*"], "bob": []})
    mw = ToolCurationMiddleware(policy)
    upstream = [_StubResource("echo+echo://user/{name}"), _StubResource("echo+echo://x/{y}")]

    async def call_next(_: Any) -> list[_StubResource]:
        return upstream

    alice = await mw.on_list_resource_templates(_ctx("alice"), call_next)  # type: ignore[arg-type]
    assert [t.key for t in alice] == ["echo+echo://user/{name}"]
    assert await mw.on_list_resource_templates(_ctx("bob"), call_next) == []  # type: ignore[arg-type]


class _Router:
    def __init__(self, routes: dict[str, ResourceRoute]) -> None:
        self.routes = routes
        self.reads: list[tuple[ResourceRoute, str, dict[str, Any]]] = []

    def resolve_resource(self, uri: str) -> ResourceRoute | None:
        return self.routes.get(uri)

    async def read_resource(
        self, route: ResourceRoute, *, identity: str, request_context: dict[str, Any]
    ) -> list[ReadResourceContents]:
        self.reads.append((route, identity, request_context))
        return [ReadResourceContents(content="data", mime_type="text/plain")]


_GREETING = ResourceRoute("echo", "echo://static/greeting", ("echo+echo://static/greeting",))
_USER = ResourceRoute(
    "echo", "echo://user/nick", ("echo+echo://user/nick", "echo+echo://user/{name}")
)


async def test_read_allowed_forwards_with_identity_and_bearer() -> None:
    policy = _policy_with({"alice": ["echo+*"], "bob": []})
    router = _Router({"echo+echo://static/greeting": _GREETING})
    mw = ResourceReadMiddleware(policy, router)
    ctx = _ctx("alice", _StubReadParams(AnyUrl("echo+echo://static/greeting")))  # type: ignore[arg-type]

    out = await mw.on_read_resource(ctx, _no_next)  # type: ignore[arg-type]

    assert out == [ReadResourceContents(content="data", mime_type="text/plain")]
    assert router.reads == [(_GREETING, "alice", {"bearer_token": "jwt-alice"})]


async def test_read_via_template_allowed_by_template_glob() -> None:
    # Allowing the template's own URI lets the identity read through it.
    policy = _policy_with({"alice": ["echo+echo://user/{name}"], "bob": []})
    router = _Router({"echo+echo://user/nick": _USER})
    mw = ResourceReadMiddleware(policy, router)
    ctx = _ctx("alice", _StubReadParams("echo+echo://user/nick"))
    assert await mw.on_read_resource(ctx, _no_next)  # type: ignore[arg-type]


async def test_read_disallowed_is_refused_like_a_tool() -> None:
    policy = _policy_with({"alice": ["echo+*"], "bob": []})
    router = _Router({"echo+echo://static/greeting": _GREETING})
    mw = ResourceReadMiddleware(policy, router)
    ctx = _ctx("bob", _StubReadParams("echo+echo://static/greeting"))

    with pytest.raises(McpError, match="POLICY_REJECTED") as info:
        await mw.on_read_resource(ctx, _no_next)  # type: ignore[arg-type]
    assert info.value.error.code == -32002
    assert "not allowed for identity 'bob'" in info.value.error.message
    assert router.reads == []


async def test_read_unknown_but_disallowed_does_not_leak_existence() -> None:
    policy = _policy_with({"alice": ["echo+echo://static/*"], "bob": []})
    mw = ResourceReadMiddleware(policy, _Router({}))
    with pytest.raises(McpError, match="POLICY_REJECTED"):
        await mw.on_read_resource(
            cast(Any, _ctx("bob", _StubReadParams("echo+echo://anything"))), cast(Any, _no_next)
        )


async def test_read_unknown_but_allowed_is_not_found() -> None:
    policy = _policy_with({"alice": ["echo+*"], "bob": []})
    mw = ResourceReadMiddleware(policy, _Router({}))
    with pytest.raises(McpError, match="Unknown resource"):
        await mw.on_read_resource(
            cast(Any, _ctx("alice", _StubReadParams("echo+echo://nothing"))), cast(Any, _no_next)
        )


async def test_read_without_identity_is_refused() -> None:
    policy = _policy_with({"alice": ["echo+*"], "bob": []})
    mw = ResourceReadMiddleware(policy, _Router({}))
    with pytest.raises(McpError, match="IDENTITY_UNKNOWN"):
        await mw.on_read_resource(
            cast(Any, _ctx(None, _StubReadParams("echo+echo://static/greeting"))), cast(Any, _no_next)
        )


def _audit_lines(sink: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in sink.getvalue().splitlines()]


async def test_audit_resource_read_ok_without_content() -> None:
    policy = _policy_with({"alice": ["echo+*"], "bob": []})
    sink = io.StringIO()
    mw = AuditMiddleware(Audit(sink=sink), policy)

    async def call_next(_: Any) -> list[ReadResourceContents]:
        return [ReadResourceContents(content="TOP-SECRET", mime_type="text/plain")]

    ctx = _ctx("alice", _StubReadParams("echo+echo://static/greeting"))
    await mw.on_read_resource(ctx, call_next)  # type: ignore[arg-type]

    (line,) = _audit_lines(sink)
    assert line["method"] == "resources/read"
    assert line["status"] == "ok"
    assert line["identity"] == "alice"
    assert line["uri"] == "echo+echo://static/greeting"
    assert line["fanout"] == "echo"
    assert "duration_ms" in line
    assert "TOP-SECRET" not in sink.getvalue()


async def test_audit_resource_read_error() -> None:
    policy = _policy_with({"alice": ["echo+*"], "bob": []})
    sink = io.StringIO()
    audit_mw = AuditMiddleware(Audit(sink=sink), policy)
    gate = ResourceReadMiddleware(policy, _Router({"echo+echo://static/greeting": _GREETING}))
    ctx = _ctx("bob", _StubReadParams("echo+echo://static/greeting"))

    async def call_next(c: Any) -> Any:
        return await gate.on_read_resource(c, cast(Any, _no_next))

    with pytest.raises(McpError):
        await audit_mw.on_read_resource(ctx, call_next)  # type: ignore[arg-type]

    (line,) = _audit_lines(sink)
    assert line["status"] == "error"
    assert line["error_code"] == "POLICY_REJECTED"
    assert line["identity"] == "bob"
    assert line["uri"] == "echo+echo://static/greeting"
