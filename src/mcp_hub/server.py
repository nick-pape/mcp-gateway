"""Hub server: composes everything.

The :class:`Hub` class:

1. Spawns one :class:`Fanout` per backend MCP via the configured
   :class:`SecretBackend`.
2. Discovers each backend's tool schema by querying one stdio child
   per fanout.
3. Registers each tool with FastMCP under the prefix ``<mcp_name>_``,
   and keeps those registrations current: an upstream's tools are listed
   again when it sends ``notifications/tools/list_changed`` and every
   ``server.tool_refresh_s`` seconds (:meth:`Hub.refresh_tools`); when they
   change, connected clients get ``notifications/tools/list_changed``.
   Each tool's handler routes through the Fanout for per-identity
   dispatch. Lists each backend's resources and resource templates under
   hub URIs ``<mcp_name>+<upstream-uri>`` (read-only; see
   :mod:`mcp_hub.resources`).
4. Installs the middleware chain (identity, curation, HITL, audit,
   resource reads) in order.
5. Exposes the FastMCP app for ``run(transport="http", ...)``.

Per-identity multi-tenancy: the Fanout (Phase 2) holds N stdio children
per backend (one per identity). When a tool call arrives, the registered
handler reads the identity from context state (set by IdentityMiddleware)
and dispatches to the matching child via ``fanout.call(identity, ...)``.

This preserves the architecture's per-identity isolation properties
without forcing FastMCP's static-tool model to know about identities.

For ``/hitl/ack`` webhook integration with NtfyApprover, callers should
register a custom Starlette route on the underlying ASGI app (see
__main__.py).
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import keyword
import logging
import os
import re
import weakref
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.tools.tool import ToolResult
from mcp import McpError
from mcp.server.lowlevel.helper_types import ReadResourceContents
from mcp.server.session import ServerSession
from mcp.types import INTERNAL_ERROR, Annotations, ContentBlock, ErrorData, TextContent
from pydantic import AnyUrl, Field, TypeAdapter, ValidationError

from mcp_fanout import ContainerFanout, Fanout, HttpFanout

from .audit import Audit
from .auth import InboundAuthenticator
from .auth_strategies import CTX_KEY_BEARER_TOKEN
from .errors import ErrorCode
from .factory import build_docker_client, build_fanout
from .interfaces import Approver, SecretBackend
from .middleware import (
    AuditMiddleware,
    HITLMiddleware,
    IdentityMiddleware,
    ResourceReadMiddleware,
    SessionTrackingMiddleware,
    ToolCurationMiddleware,
)
from .policy import Policy
from .resources import (
    ProxiedResource,
    ProxiedResourceTemplate,
    ResourceRoute,
    contents_from_upstream,
    is_scheme_safe,
    to_hub_uri,
    uri_template_matches,
)

logger = logging.getLogger(__name__)


# Sentinel used as the default value for non-required parameters in the
# forged tool signature. FastMCP unpacks the call's arguments through the
# forged signature; if the agent omitted an optional parameter, the
# handler receives _UNSET for it. We strip _UNSET-valued kwargs before
# forwarding to the upstream MCP. This preserves the agent's ability to
# intentionally pass JSON null (which arrives as Python None) for tools
# whose schemas declare a field nullable, while not forwarding a fake
# null for fields the agent never set — Outline's Zod schemas reject
# null on plain `string`/`boolean` optional fields.
_UNSET: Any = object()


def _python_param_names(prop_names: list[str]) -> dict[str, str]:
    """Map each upstream input property to a usable Python parameter name.

    The forged handler signature needs real identifiers, but JSON-schema
    property names can be Python keywords (``from``, ``class``) or contain
    characters like ``-``. Those get a sanitized, unique name (``from_``,
    ``dry_run_``); valid names map to themselves.
    """
    taken = {p for p in prop_names if p.isidentifier() and not keyword.iskeyword(p)}
    names: dict[str, str] = {}
    for prop in prop_names:
        if prop in taken:
            names[prop] = prop
            continue
        candidate = re.sub(r"\W", "_", prop)
        if not candidate or not candidate.isidentifier():
            candidate = f"p_{candidate}"
        candidate += "_"
        while candidate in taken or keyword.iskeyword(candidate):
            candidate += "_"
        taken.add(candidate)
        names[prop] = candidate
    return names


# All three fanouts implement this duck-typed interface (mcp_name,
# identities, start_eager_or_die, call, close). server.py treats them
# uniformly via this union.
FanoutLike = Fanout | HttpFanout | ContainerFanout


class Hub:
    """Composed MCP gateway: fanouts + middleware + tool routing."""

    def __init__(
        self,
        *,
        policy: Policy,
        secret_backend: SecretBackend,
        approver: Approver,
        validator: InboundAuthenticator,
        audit: Audit,
        runtime_dir: Path,
    ) -> None:
        self._policy = policy
        # Tools the hub added a ``justification`` parameter to (see _register_tool).
        self.justification_tools: set[str] = set()
        self._secret_backend = secret_backend
        self._approver = approver
        self._validator = validator
        self._audit = audit
        self._runtime_dir = runtime_dir
        self._fanouts: dict[str, FanoutLike] = {}
        # Proxied upstream resources, by hub URI, and resource templates.
        self._resources: dict[str, ProxiedResource] = {}
        self._templates: list[ProxiedResourceTemplate] = []
        # Each upstream's tools as last listed, by upstream tool name: what
        # refresh_tools diffs against.
        self._upstream_tools: dict[str, dict[str, dict[str, Any]]] = {}
        self._refresh_locks: dict[str, asyncio.Lock] = {}
        self._refresh_task: asyncio.Task[None] | None = None
        # Refreshes started by upstream notifications (kept so they aren't GC'd).
        self._background: set[asyncio.Task[bool]] = set()
        # Client sessions to tell when the hub's tools change.
        self._sessions: weakref.WeakSet[ServerSession] = weakref.WeakSet()
        # FastMCP app — middleware installed at __init__ so tests can drive
        # it before start() is called.
        self.mcp = FastMCP(
            name="mcp-gateway",
            instructions="Multi-tenant MCP gateway. JWT auth required.",
        )
        self._install_middleware()

    @property
    def approver(self) -> Approver:
        """Public access for the webhook handler in __main__."""
        return self._approver

    @property
    def fanouts(self) -> Mapping[str, FanoutLike]:
        return self._fanouts

    # -----------------------------------------------------------------------
    # Lifecycle
    # -----------------------------------------------------------------------

    async def start(self) -> None:
        """Spawn fanouts (eager-or-die) and register their tools.

        Failure during any fanout's start aborts the whole hub.
        """
        # 1. Build all fanouts — one per MCP defined in policy. The
        #    factory dispatches to stdio Fanout vs HttpFanout vs
        #    ContainerFanout based on each MCP's transport setting.
        # 1a. Lazily construct a Docker client only if any container-transport
        #     MCP is present. The hub deploys without DOCKER_HOST configured
        #     don't pay the import cost for the docker SDK.
        docker_client: object | None = None
        if any(mc.transport == "container" for mc in self._policy.config.mcps.values()):
            docker_client = build_docker_client()
        for mcp_name, mcp_config in self._policy.config.mcps.items():
            self._fanouts[mcp_name] = build_fanout(
                mcp_name,
                mcp_config,
                identities=self._policy.config.identities,
                secret_backend=self._secret_backend,
                runtime_dir=self._runtime_dir,
                auth_config=self._policy.config.auth,
                docker_client=docker_client,
            )
        # 1b. Re-list an upstream's tools when it says they changed.
        for mcp_name, fanout in self._fanouts.items():
            if isinstance(fanout, (Fanout, HttpFanout)):
                fanout.on_notification = functools.partial(
                    self._on_upstream_notification, mcp_name
                )
        # 2. Eager-spawn each in turn. If any fails, close already-started
        #    ones before re-raising.
        try:
            for fanout in self._fanouts.values():
                await fanout.start_eager_or_die()
        except Exception:
            await self.close()
            raise
        # 3. Discover tools and resources from each fanout and register
        #    them with FastMCP.
        await self._register_all()
        # 4. Poll for tool changes upstreams don't announce.
        if self._policy.config.server.tool_refresh_s > 0:
            self._refresh_task = asyncio.create_task(self._refresh_loop())

    async def close(self) -> None:
        """Tear down all fanouts. Idempotent."""
        for task in [self._refresh_task, *self._background]:
            if task is not None:
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
        self._refresh_task = None
        for fanout in self._fanouts.values():
            try:
                await fanout.close()
            except Exception:
                logger.exception("error closing fanout %s", fanout.mcp_name)
        self._fanouts.clear()
        try:
            await self._validator.close()
        except Exception:
            logger.exception("error closing JWT validator")
        try:
            await self._approver.close()
        except Exception:
            logger.exception("error closing approver")

    # -----------------------------------------------------------------------
    # Internals
    # -----------------------------------------------------------------------

    def _install_middleware(self) -> None:
        # Order: identity → curation → HITL → audit.
        # FastMCP's middleware list is processed in registration order
        # (first-added wraps outer-most). Audit wraps last so it can
        # log success/failure of the whole chain.
        self.mcp.add_middleware(IdentityMiddleware(self._validator))
        self.mcp.add_middleware(SessionTrackingMiddleware(self._sessions))
        self.mcp.add_middleware(ToolCurationMiddleware(self._policy, self.justification_tools))
        # Pull HITL timeout from approver config (policy.yaml's
        # approver.config.timeout_default_s). Falls back to 120s if absent.
        approver_cfg = self._policy.config.approver.config or {}
        hitl_timeout = float(approver_cfg.get("timeout_default_s", 120.0))
        self.mcp.add_middleware(
            HITLMiddleware(self._policy, self._approver, default_timeout_s=hitl_timeout)
        )
        self.mcp.add_middleware(AuditMiddleware(self._audit, self._policy))
        # Innermost: answers resources/read itself (inside audit, so refused
        # and failed reads are audited).
        self.mcp.add_middleware(ResourceReadMiddleware(self._policy, self))

    async def _register_all(self) -> None:
        """Discover and register tools and resources from each running fanout.

        For each fanout: pick the first identity, query its child for
        ``tools/list``, and register each returned tool with FastMCP
        under the prefix ``<mcp_name>_``. The handler routes through the
        Fanout using the per-request identity from context state. Then the
        same for resources (:meth:`_register_resources`).
        """
        boot_request_context = self._boot_request_context()
        if boot_request_context:
            logger.info("registering tools with the boot-time bearer (fanout_jwt)")
        for mcp_name, fanout in self._fanouts.items():
            tools = await self._list_tools(mcp_name, fanout, boot_request_context)
            self._apply_tools(mcp_name, fanout, tools or [])
            await self._register_resources(mcp_name, fanout, boot_request_context)

    def _boot_request_context(self) -> dict[str, Any]:
        """Request context for the hub's own calls (discovery, refresh).

        The hub has no per-identity JWT outside an inbound request, so
        calls to fanouts that need a bearer token (JwtPassthrough on
        container fanouts) carry the hub's own service-account JWT
        (fanout_jwt, re-read each time: it rotates). Wrappers accept
        aud=mcp-fanout-svc as a trusted-hub bootstrap audience alongside
        their per-identity audience; see entrypoint.py's OIDC_BOOT_AUDIENCE.
        If the file doesn't exist (e.g. test deploys with no refresher),
        there is no token: fine for fanouts that don't need one.
        """
        # fanout_jwt lives alongside policy.yaml in the config dir; derive it
        # from MCP_HUB_CONFIG so it follows the deployment's path layout.
        jwt_path = (
            Path(os.environ.get("MCP_HUB_CONFIG", "/etc/mcp-gateway/policy.yaml")).parent
            / "fanout_jwt"
        )
        boot_bearer: str | None = None
        if jwt_path.exists():
            with contextlib.suppress(OSError):
                boot_bearer = jwt_path.read_text().strip() or None
        return {CTX_KEY_BEARER_TOKEN: boot_bearer} if boot_bearer else {}

    async def _list_tools(
        self, mcp_name: str, fanout: FanoutLike, request_context: dict[str, Any]
    ) -> list[dict[str, Any]] | None:
        """An upstream's ``tools/list``, as its first identity; None on an error reply.

        A failed call raises.
        """
        response = await _fanout_call(
            fanout,
            identity=next(iter(fanout.identities)),
            request={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            request_context=request_context,
        )
        if "error" in response:
            logger.warning("tools: %s tools/list failed: %s", mcp_name, response["error"])
            return None
        tools = (response.get("result") or {}).get("tools") or []
        return [t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)]

    def _apply_tools(
        self, mcp_name: str, fanout: FanoutLike, tools: list[dict[str, Any]]
    ) -> bool:
        """Make the hub's ``<mcp_name>_*`` tools match ``tools``; True if any changed."""
        new = {t["name"]: t for t in tools}
        old = self._upstream_tools.get(mcp_name, {})
        if new == old:
            return False
        gone = old.keys() - new.keys()
        changed = [name for name, defn in new.items() if old.get(name) != defn]
        for name in gone | {n for n in changed if n in old}:
            prefixed = f"{mcp_name}_{name}"
            with contextlib.suppress(Exception):
                self.mcp._tool_manager.remove_tool(prefixed)  # noqa: SLF001
            self.justification_tools.discard(prefixed)
        for name in changed:
            self._register_one_tool(mcp_name, fanout, new[name])
        self._upstream_tools[mcp_name] = new
        if old:
            logger.info(
                "tools: %s changed: %d added, %d removed, %d updated",
                mcp_name,
                len(new.keys() - old.keys()),
                len(gone),
                len([n for n in changed if n in old]),
            )
        return True

    async def refresh_tools(self, mcp_name: str) -> bool:
        """List ``mcp_name``'s tools again and apply what changed.

        Returns True if the hub's tools changed (connected clients are then
        sent ``notifications/tools/list_changed``). If the upstream can't
        be listed, its tools stay as they were.
        """
        fanout = self._fanouts.get(mcp_name)
        if fanout is None:
            return False
        async with self._refresh_locks.setdefault(mcp_name, asyncio.Lock()):
            try:
                tools = await self._list_tools(mcp_name, fanout, self._boot_request_context())
            except Exception as exc:
                logger.warning("tools: refresh of %s failed, tools kept: %s", mcp_name, exc)
                return False
            if tools is None:
                return False
            changed = self._apply_tools(mcp_name, fanout, tools)
        if changed:
            await self._notify_tools_changed()
        return changed

    def _on_upstream_notification(self, mcp_name: str, message: dict[str, Any]) -> None:
        """A fanout's notification callback: refresh on ``tools/list_changed``.

        Called while the fanout is mid-call, so the refresh runs as its own task.
        """
        if message.get("method") != "notifications/tools/list_changed":
            return
        task = asyncio.create_task(self.refresh_tools(mcp_name))
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    async def _refresh_loop(self) -> None:
        """Every ``server.tool_refresh_s``, refresh each upstream's tools.

        Container upstreams are skipped: listing would keep the first
        identity's container from ever going idle.
        """
        interval = self._policy.config.server.tool_refresh_s
        while True:
            await asyncio.sleep(interval)
            for mcp_name, fanout in list(self._fanouts.items()):
                if isinstance(fanout, ContainerFanout):
                    continue
                try:
                    await self.refresh_tools(mcp_name)
                except Exception:
                    logger.exception("tools: refresh of %s failed", mcp_name)

    async def _notify_tools_changed(self) -> None:
        """Send ``notifications/tools/list_changed`` to every known session."""
        for session in list(self._sessions):
            try:
                async with asyncio.timeout(5):
                    await session.send_tool_list_changed()
            except Exception:
                # Gone (closed stream) or stuck: forget it.
                self._sessions.discard(session)

    # -----------------------------------------------------------------------
    # Resources (read-only)
    # -----------------------------------------------------------------------

    async def _register_resources(
        self, mcp_name: str, fanout: FanoutLike, request_context: dict[str, Any]
    ) -> None:
        """List an upstream's resources and templates under hub URIs.

        Asks the fanout's first identity, like tool discovery. An upstream
        that doesn't do resources (``-32601``, any error, or a failed call)
        just has none; boot goes on.
        """
        if not is_scheme_safe(mcp_name):
            logger.warning(
                "resources: MCP name %r can't prefix a URI scheme; its resources "
                "are not proxied",
                mcp_name,
            )
            return
        identity = next(iter(fanout.identities))
        resources = await self._list_upstream(
            mcp_name, fanout, identity, "resources/list", "resources", request_context
        )
        templates = await self._list_upstream(
            mcp_name,
            fanout,
            identity,
            "resources/templates/list",
            "resourceTemplates",
            request_context,
        )
        for res_def in resources:
            self._register_one_resource(mcp_name, res_def)
        for tpl_def in templates:
            self._register_one_template(mcp_name, tpl_def)
        if resources or templates:
            logger.info(
                "resources: %s has %d resources, %d templates",
                mcp_name,
                len(resources),
                len(templates),
            )

    async def _list_upstream(
        self,
        mcp_name: str,
        fanout: FanoutLike,
        identity: str,
        method: str,
        key: str,
        request_context: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """All pages of an upstream ``*/list`` call; [] if it isn't supported."""
        items: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(_MAX_LIST_PAGES):
            request: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
            if cursor is not None:
                request["params"] = {"cursor": cursor}
            try:
                response = await _fanout_call(
                    fanout, identity=identity, request=request, request_context=request_context
                )
            except Exception as exc:
                logger.warning("resources: %s %s failed: %s", mcp_name, method, exc)
                return []
            if "error" in response:
                logger.debug("resources: %s has no %s: %s", mcp_name, method, response["error"])
                return []
            result = response.get("result") or {}
            items.extend(i for i in result.get(key) or [] if isinstance(i, dict))
            cursor = result.get("nextCursor")
            if not isinstance(cursor, str) or not cursor:
                return items
        logger.warning(
            "resources: %s %s: stopped after %d pages", mcp_name, method, _MAX_LIST_PAGES
        )
        return items

    def _register_one_resource(self, mcp_name: str, res_def: dict[str, Any]) -> None:
        upstream_uri = res_def.get("uri")
        if not isinstance(upstream_uri, str):
            return
        try:
            resource = ProxiedResource(
                uri=AnyUrl(to_hub_uri(mcp_name, upstream_uri)),
                mcp_name=mcp_name,
                upstream_uri=upstream_uri,
                **_listing_fields(res_def, default_name=upstream_uri),
            )
        except ValidationError as exc:
            logger.warning(
                "resources: %s resource %r skipped: not a valid hub URI (%s)",
                mcp_name,
                upstream_uri,
                exc.errors()[0].get("msg"),
            )
            return
        self._resources[resource.key] = resource
        self.mcp.add_resource(resource)

    def _register_one_template(self, mcp_name: str, tpl_def: dict[str, Any]) -> None:
        upstream_template = tpl_def.get("uriTemplate")
        if not isinstance(upstream_template, str):
            return
        try:
            template = ProxiedResourceTemplate(
                uri_template=to_hub_uri(mcp_name, upstream_template),
                mcp_name=mcp_name,
                upstream_uri_template=upstream_template,
                parameters={},
                **_listing_fields(tpl_def, default_name=upstream_template),
            )
        except ValidationError as exc:
            logger.warning(
                "resources: %s template %r skipped (%s)",
                mcp_name,
                upstream_template,
                exc.errors()[0].get("msg"),
            )
            return
        self._templates.append(template)
        self.mcp.add_template(template)

    def resolve_resource(self, hub_uri: str) -> ResourceRoute | None:
        """Where a read of ``hub_uri`` goes, or None if no upstream lists it."""
        resource = self._resources.get(hub_uri)
        if resource is not None:
            return ResourceRoute(resource.mcp_name, resource.upstream_uri, (hub_uri,))
        for template in self._templates:
            prefix = to_hub_uri(template.mcp_name, "")
            if hub_uri.startswith(prefix) and uri_template_matches(
                template.uri_template, hub_uri
            ):
                return ResourceRoute(
                    template.mcp_name,
                    hub_uri[len(prefix) :],
                    (hub_uri, template.uri_template),
                )
        return None

    async def read_resource(
        self,
        route: ResourceRoute,
        *,
        identity: str,
        request_context: dict[str, Any],
    ) -> list[ReadResourceContents]:
        """Forward ``resources/read`` with the upstream URI, as ``identity``."""
        fanout = self._fanouts[route.mcp_name]
        try:
            response = await _fanout_call(
                fanout,
                identity=identity,
                request={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "resources/read",
                    "params": {"uri": route.upstream_uri},
                },
                request_context=request_context,
            )
        except Exception as exc:
            raise McpError(
                ErrorData(
                    code=INTERNAL_ERROR,
                    message=f"{ErrorCode.BACKEND_UNREACHABLE}: upstream "
                    f"{route.mcp_name} resources/read: {exc}",
                )
            ) from exc
        if "error" in response:
            err = response["error"] if isinstance(response["error"], dict) else {}
            code = err.get("code")
            raise McpError(
                ErrorData(
                    code=code if isinstance(code, int) else INTERNAL_ERROR,
                    message=f"{ErrorCode.BACKEND_ERROR}: upstream {route.mcp_name}: "
                    f"{err.get('message', response['error'])}",
                )
            )
        try:
            return contents_from_upstream(response.get("result") or {})
        except ValueError as exc:
            raise McpError(
                ErrorData(
                    code=INTERNAL_ERROR,
                    message=f"{ErrorCode.BACKEND_ERROR}: upstream {route.mcp_name}: {exc}",
                )
            ) from exc

    def _register_one_tool(
        self, mcp_name: str, fanout: FanoutLike, tool_def: dict[str, Any]
    ) -> None:
        """Register one upstream tool with FastMCP under prefix.

        The handler closes over ``mcp_name``, ``fanout``, and the
        upstream tool name so the dispatch logic at call time is
        self-contained.
        """
        upstream_name = tool_def["name"]
        prefixed_name = f"{mcp_name}_{upstream_name}"
        description = tool_def.get("description", "")
        # Defensive copy — we mutate the schema below to inject
        # ``justification`` for HITL-gated tools, and tool_def comes
        # from the upstream MCP's tools/list which we don't own.
        input_schema = dict(tool_def.get("inputSchema") or {"type": "object", "properties": {}})
        input_schema["properties"] = dict(input_schema.get("properties", {}))
        input_schema["required"] = list(input_schema.get("required", []))

        # If an identity allowed this tool must get it approved, that caller
        # has to send a justification. Register it as an OPTIONAL parameter
        # (HITLMiddleware rejects a push-approve call without one), and let
        # ToolCurationMiddleware show it, required, only to identities that
        # need it: everyone else never sees the field (it cost every call
        # tokens to write, for nobody to read).
        gates_hitl = self._policy.is_tool_ever_push_approved(prefixed_name)
        if gates_hitl and "justification" not in input_schema["properties"]:
            self.justification_tools.add(prefixed_name)
            input_schema["properties"]["justification"] = {
                "type": "string",
                "description": (
                    "Required for push-approve tools: a brief, specific "
                    "explanation of WHY this call should be approved. The "
                    "human reviewer sees this as the primary signal for "
                    "deciding. Vague text ('user requested this') will "
                    "likely be rejected; reference concrete intent."
                ),
            }

        # Python names for the forged signature below; properties that aren't
        # identifiers (e.g. `from`) are renamed and mapped back in the handler.
        param_names = _python_param_names(list(input_schema.get("properties", {})))
        renamed = {py: prop for prop, py in param_names.items() if py != prop}

        # FastMCP introspects the function's signature for both schema
        # generation AND argument unpacking. **kwargs is rejected by its
        # validator, but a function with __signature__ overridden to a
        # Signature of KEYWORD_ONLY params (matching the upstream tool's
        # input schema) passes validation AND tells FastMCP what arg
        # names to extract from the call's `arguments` dict.
        async def handler(**arguments: Any) -> str | ToolResult:
            from fastmcp.server.dependencies import get_context

            ctx = get_context()
            identity: str | None = ctx.get_state("identity")
            if identity is None:
                raise RuntimeError(
                    f"{ErrorCode.IDENTITY_UNKNOWN}: tool {prefixed_name} called with no identity"
                )
            # Restore upstream property names (`from_` -> `from`).
            arguments = {renamed.get(k, k): v for k, v in arguments.items()}
            # Defense-in-depth: HITL middleware also strips ``justification``
            # from context.message.arguments before call_next, but pop here
            # too in case the upstream FastMCP version doesn't propagate
            # the middleware mutation. Justification is hub-only metadata
            # and the upstream MCP would reject it as an unknown parameter.
            arguments.pop("justification", None)
            # Drop kwargs whose value is the _UNSET sentinel — these are
            # optional parameters the agent didn't pass, which FastMCP
            # filled in from the forged signature's default. Forwarding
            # them as JSON null breaks upstream MCPs whose optional-field
            # schemas don't declare nullable=true (e.g. Outline's Zod).
            # Explicit None from the agent is preserved.
            arguments = {k: v for k, v in arguments.items() if v is not _UNSET}
            # Per-identity forced args (clobbers agent values, including
            # those the agent helpfully supplied to try to widen access).
            # Used to gate index_search.sources per identity so alfred
            # can't see recipe content, etc. See Policy.tool_arg_overrides.
            forced_args = self._policy.tool_arg_overrides(identity, prefixed_name)
            if forced_args:
                arguments.update(forced_args)
                logger.info(
                    "policy: forced args on %s for %s: %s",
                    prefixed_name,
                    identity,
                    list(forced_args),
                )
            # Build request_context for HTTP-fanout auth strategies.
            # Only HttpFanout reads it; stdio Fanout ignores the kwarg.
            bearer_token = ctx.get_state(CTX_KEY_BEARER_TOKEN)
            request_context: dict[str, Any] = {}
            if isinstance(bearer_token, str):
                request_context[CTX_KEY_BEARER_TOKEN] = bearer_token
            response = await _fanout_call(
                fanout,
                identity=identity,
                request={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": upstream_name, "arguments": arguments},
                },
                request_context=request_context,
            )
            if "error" in response:
                err = response["error"]
                raise RuntimeError(
                    f"{ErrorCode.BACKEND_CHILD_DEAD}: upstream "
                    f"{mcp_name}/{upstream_name}: {err.get('message', err)}"
                )
            return _relay_result(response.get("result", {}))

        # Forge the signature: one KEYWORD_ONLY param per upstream-tool input
        # property. FastMCP's validator only rejects VAR_POSITIONAL / VAR_KEYWORD
        # kinds; explicit named params pass through.
        import inspect as _inspect

        # A renamed parameter carries its upstream name as a Pydantic alias, so
        # FastMCP still validates calls that use the upstream's field names.
        properties: dict[str, Any] = input_schema.get("properties", {})
        required = set(input_schema.get("required", []))
        forged_params = [
            _inspect.Parameter(
                name=param_names[prop_name],
                kind=_inspect.Parameter.KEYWORD_ONLY,
                default=_inspect.Parameter.empty if prop_name in required else _UNSET,
                annotation=(
                    Any
                    if param_names[prop_name] == prop_name
                    else Annotated[Any, Field(alias=prop_name)]
                ),
            )
            for prop_name in properties
        ]
        handler.__signature__ = _inspect.Signature(  # type: ignore[attr-defined]
            parameters=forged_params, return_annotation=str
        )
        # Pydantic walks __annotations__ (via typing.get_type_hints) for
        # arguments-schema validation; __signature__ alone isn't enough.
        handler.__annotations__ = {p.name: p.annotation for p in forged_params}
        handler.__annotations__["return"] = str

        from fastmcp.tools.tool import FunctionTool

        tool = FunctionTool.from_function(
            fn=handler,
            name=prefixed_name,
            description=description,
        )
        # Replace the auto-generated parameters schema with the upstream's
        # actual tool schema so the LLM sees correct field names/types.
        tool.parameters = input_schema
        # The tool manager, not FastMCP.add_tool: that one also queues a
        # list_changed for the current request's session only; the hub tells
        # every session itself (_notify_tools_changed).
        self.mcp._tool_manager.add_tool(tool)  # noqa: SLF001


# Upper bound on pages fetched from an upstream's resources/*list at boot.
_MAX_LIST_PAGES = 100


def _listing_fields(defn: dict[str, Any], *, default_name: str) -> dict[str, Any]:
    """The listing fields of an upstream resource or template, for FastMCP."""
    fields: dict[str, Any] = {"name": defn.get("name") or default_name}
    for src, dst in (("title", "title"), ("description", "description"), ("mimeType", "mime_type")):
        if isinstance(defn.get(src), str):
            fields[dst] = defn[src]
    if isinstance(defn.get("annotations"), dict):
        with contextlib.suppress(ValidationError):
            fields["annotations"] = Annotations.model_validate(defn["annotations"])
    return fields


# ---------------------------------------------------------------------------
# Generic fanout-call shim
# ---------------------------------------------------------------------------


async def _fanout_call(
    fanout: FanoutLike,
    *,
    identity: str,
    request: dict[str, Any],
    request_context: dict[str, Any],
) -> dict[str, Any]:
    """Dispatch ``call`` across all three Fanout impls.

    Stdio :class:`Fanout.call` doesn't take ``request_context``; the two
    HTTP-shaped fanouts (:class:`HttpFanout` and :class:`ContainerFanout`)
    do. We isolate the type-narrow here so every other call site stays
    uniform.
    """
    if isinstance(fanout, (HttpFanout, ContainerFanout)):
        return await fanout.call(
            identity=identity,
            request=request,
            request_context=request_context,
        )
    return await fanout.call(identity=identity, request=request)


# ---------------------------------------------------------------------------
_CONTENT_BLOCKS: TypeAdapter[ContentBlock] = TypeAdapter(ContentBlock)


# ``[IMAGE:data:image/png;base64,...]``: how an upstream that can only return
# text (Home Assistant's MCP server: a script's response is JSON text) hands
# over a picture. Relayed as text it reaches the model as tens of thousands of
# base64 tokens and is never seen as an image (a 54 KB card snapshot cost
# Snoop +41k prompt tokens and 9 s, 2026-12-01), so each one becomes an MCP
# image block, which agent runtimes attach as an actual image.
_INLINE_IMAGE = re.compile(r"\[IMAGE:data:(image/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=]+)\]")
_INLINE_IMAGE_MAX = 4
_INLINE_IMAGE_MAX_B64 = 8 * 1024 * 1024


def _lift_inline_images(content: list[Any]) -> list[Any]:
    """Moves inline data-URI image markers out of text blocks into image blocks."""
    out: list[Any] = []
    images: list[dict[str, str]] = []
    for block in content:
        is_text = isinstance(block, dict) and block.get("type") == "text"
        if not (is_text and "[IMAGE:data:image/" in str(block.get("text", ""))):
            out.append(block)
            continue

        def lift(m: re.Match[str]) -> str:
            if len(images) >= _INLINE_IMAGE_MAX or len(m.group(2)) > _INLINE_IMAGE_MAX_B64:
                return "[image omitted: too many or too large]"
            images.append({"type": "image", "mimeType": m.group(1), "data": m.group(2)})
            return f"[image {len(images)} attached]"

        out.append({**block, "text": _INLINE_IMAGE.sub(lift, str(block["text"]))})
    return out + images


def _relay_result(result: dict[str, Any]) -> str | ToolResult:
    """Turn an upstream ``tools/call`` result into what the hub returns.

    The common case, a single text block, stays a plain string. A result with
    several blocks or non-text ones (an image, a resource link) is relayed
    block for block as a :class:`ToolResult`, so nothing the upstream sent is
    dropped; its structured ``result`` (the hub's tools declare a string
    output schema) is the text blocks joined. Anything that isn't a valid
    content list falls back to the result serialized as JSON text.

    ``isError`` is not relayed (pre-existing behaviour): an upstream error
    result reaches the caller as its text.
    """
    content = result.get("content", [])
    if isinstance(content, list) and content:
        content = _lift_inline_images(content)
        first = content[0]
        if len(content) == 1 and isinstance(first, dict) and first.get("type") == "text":
            return str(first.get("text", ""))
        try:
            blocks = [_CONTENT_BLOCKS.validate_python(b) for b in content]
        except ValidationError:
            logger.warning("upstream result has malformed content; relaying as JSON")
        else:
            text = "\n".join(b.text for b in blocks if isinstance(b, TextContent))
            return ToolResult(content=blocks, structured_content={"result": text})
    import json as _json

    return _json.dumps(result, separators=(",", ":"))


# TextContent helper export to satisfy mypy that we use it
# ---------------------------------------------------------------------------

__all__ = ["Hub", "TextContent"]
