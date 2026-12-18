"""FastMCP middleware: identity, tool curation, HITL gating, audit.

Hooks into FastMCP's ``Middleware`` base class. The chain runs in order
of ``add_middleware`` calls; outer-most middleware sees the request
first and the response last.

Order matters:

1. :class:`IdentityMiddleware` — first, to validate JWT and stash
   identity in context state. All later middleware can read it.
2. :class:`ToolCurationMiddleware` — filters ``tools/list``,
   ``resources/list`` and ``resources/templates/list`` per identity.
3. :class:`HITLMiddleware` — gates ``tools/call`` per-tool with the
   approver. Defense-in-depth: also re-checks tool permission.
4. :class:`AuditMiddleware` — wraps everything to emit structured
   JSONL on egress.
5. :class:`ResourceReadMiddleware` — innermost: checks
   ``allowed_resources`` and answers ``resources/read`` from the upstream.
   Inside the audit middleware, so refused reads are audited too.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Collection, MutableSet, Sequence
from typing import Any, Protocol, TypeVar

from fastmcp.resources import Resource, ResourceTemplate
from fastmcp.server.context import Context
from fastmcp.server.dependencies import get_http_request
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools.tool import Tool, ToolResult
from mcp import McpError
from mcp.server.lowlevel.helper_types import ReadResourceContents
from mcp.server.session import ServerSession
from mcp.types import (
    CallToolRequestParams,
    ErrorData,
    ListResourcesRequest,
    ListResourceTemplatesRequest,
    ListToolsRequest,
    ReadResourceRequestParams,
)

from .audit import Audit, AuditLine, hash_args, new_request_id, now_iso
from .auth import AuthFailed, InboundAuthenticator
from .errors import ErrorCode
from .interfaces import ApprovalRequest, ApprovalResult, Approver, CallOutcome
from .policy import HITLAction, Policy
from .resources import ResourceRoute


def _ctx(context: MiddlewareContext[Any]) -> Context:
    """Assert and return the FastMCP context — never None in real flows."""
    fc = context.fastmcp_context
    if fc is None:
        raise RuntimeError("middleware invoked without a fastmcp context")
    return fc

logger = logging.getLogger(__name__)

_R = TypeVar("_R")


# JSON-RPC error codes per the MCP spec are roughly:
# -32000..-32099 reserved for server errors (we use this band)
# -32001 = our generic policy/auth rejection
_RPC_AUTH_REJECTED = -32001
_RPC_POLICY_REJECTED = -32002
# MCP spec: "Resource not found" is -32002 (it shares the number with our
# policy rejection; the message tells them apart).
_RPC_RESOURCE_NOT_FOUND = -32002


# ---------------------------------------------------------------------------
# IdentityMiddleware
# ---------------------------------------------------------------------------


class IdentityMiddleware(Middleware):
    """Resolve the calling identity and attach it to context state.

    Delegates request→identity to the configured
    :class:`mcp_hub.auth.InboundAuthenticator` (OIDC JWT, static token, or
    trusted proxy — selected by ``auth.mode``), then sets state keys:

    - ``identity`` — the resolved identity name
    - ``request_id`` — a fresh ULID, used by audit + HITL approver
    - ``bearer_token`` — the inbound credential, when the authenticator
      surfaces one (OIDC mode); read by forwarding fanout strategies

    For non-HTTP transports (stdio, used in some tests), this middleware
    no-ops and lets later middleware handle missing identity.
    """

    def __init__(self, authenticator: InboundAuthenticator) -> None:
        self._auth = authenticator

    async def on_message(
        self,
        context: MiddlewareContext[Any],
        call_next: CallNext[Any, Any],
    ) -> Any:
        try:
            request = get_http_request()
        except RuntimeError:
            # No HTTP request in scope (e.g. stdio transport in tests).
            return await call_next(context)

        try:
            identity = await self._auth.authenticate(request)
        except AuthFailed as exc:
            raise McpError(
                ErrorData(
                    code=_RPC_AUTH_REJECTED,
                    message=f"{ErrorCode.AUTH_FAILED}: {exc}",
                )
            ) from exc

        _ctx(context).set_state("identity", identity.name)
        _ctx(context).set_state("request_id", new_request_id())
        # Stash the inbound bearer for HTTP-fanout strategies that forward it
        # (JwtPassthrough, SecretBearer as-agent). Only OIDC mode surfaces one;
        # non-OIDC modes leave it None and those strategies are config-rejected.
        # The key matches mcp_hub.auth_strategies.CTX_KEY_BEARER_TOKEN.
        if identity.bearer_token is not None:
            _ctx(context).set_state("bearer_token", identity.bearer_token)
        return await call_next(context)


# ---------------------------------------------------------------------------
# SessionTrackingMiddleware
# ---------------------------------------------------------------------------


class SessionTrackingMiddleware(Middleware):
    """Remember the client sessions that made an (authenticated) request.

    FastMCP only sends ``notifications/tools/list_changed`` to the session of
    the request that changed the tools; the hub's tools change in the
    background (an upstream refresh), so the hub tells every session it has
    seen. Installed after :class:`IdentityMiddleware`, so a session whose
    requests all failed auth is never tracked.
    """

    def __init__(self, sessions: MutableSet[ServerSession]) -> None:
        self._sessions = sessions

    async def on_request(
        self,
        context: MiddlewareContext[Any],
        call_next: CallNext[Any, Any],
    ) -> Any:
        fc = context.fastmcp_context
        if fc is not None and fc.request_context is not None:
            self._sessions.add(fc.request_context.session)
        return await call_next(context)


# ---------------------------------------------------------------------------
# ToolCurationMiddleware
# ---------------------------------------------------------------------------


class ToolCurationMiddleware(Middleware):
    """Filter ``tools/list`` responses per the caller's identity.

    Disallowed tools are *invisible* to the LLM — they don't appear in
    the list at all (per the architecture decision: never auto-reject
    a tool the LLM was told it could use).
    """

    def __init__(self, policy: Policy, justification_tools: Collection[str] = ()) -> None:
        self._policy = policy
        # Tools whose ``justification`` parameter the hub added: shown (and
        # required) only to identities that must get the call approved.
        self._justification_tools = justification_tools

    async def on_list_tools(
        self,
        context: MiddlewareContext[ListToolsRequest],
        call_next: CallNext[ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        tools = await call_next(context)
        identity = _ctx(context).get_state("identity")
        if identity is None:
            # No identity set (e.g. stdio test transport with no auth
            # middleware). Return nothing rather than fall open.
            return []
        return [
            self._justification_for(identity, t)
            for t in tools
            if self._policy.is_tool_allowed(identity, t.name)
        ]

    async def on_list_resources(
        self,
        context: MiddlewareContext[ListResourcesRequest],
        call_next: CallNext[ListResourcesRequest, Sequence[Resource]],
    ) -> Sequence[Resource]:
        resources = await call_next(context)
        identity = _ctx(context).get_state("identity")
        if identity is None:
            return []
        return [r for r in resources if self._policy.is_resource_allowed(identity, r.key)]

    async def on_list_resource_templates(
        self,
        context: MiddlewareContext[ListResourceTemplatesRequest],
        call_next: CallNext[ListResourceTemplatesRequest, Sequence[ResourceTemplate]],
    ) -> Sequence[ResourceTemplate]:
        templates = await call_next(context)
        identity = _ctx(context).get_state("identity")
        if identity is None:
            return []
        return [t for t in templates if self._policy.is_resource_allowed(identity, t.key)]

    def _justification_for(self, identity: str, tool: Tool) -> Tool:
        if tool.name not in self._justification_tools:
            return tool
        params = dict(tool.parameters or {})
        props = dict(params.get("properties") or {})
        required = [r for r in params.get("required") or [] if r != "justification"]
        if self._policy.needs_justification(identity, tool.name):
            required.append("justification")
        else:
            props.pop("justification", None)
        params = {**params, "properties": props, "required": required}
        return tool.model_copy(update={"parameters": params})


# ---------------------------------------------------------------------------
# HITLMiddleware
# ---------------------------------------------------------------------------


class HITLMiddleware(Middleware):
    """Gate ``tools/call`` per-tool via policy + approver.

    Three outcomes from policy:

    - ``auto-approve`` → forward to upstream
    - ``push-approve`` → call ``approver.request_approval``, forward iff APPROVED
    - ``reject``       → raise McpError immediately

    Defense-in-depth: even though :class:`ToolCurationMiddleware` already
    filtered ``tools/list``, we re-check ``is_tool_allowed`` here in case
    the LLM tried to call a tool name it wasn't shown.
    """

    def __init__(
        self,
        policy: Policy,
        approver: Approver,
        *,
        default_timeout_s: float = 120.0,
    ) -> None:
        self._policy = policy
        self._approver = approver
        self._default_timeout_s = default_timeout_s

    async def on_call_tool(
        self,
        context: MiddlewareContext[CallToolRequestParams],
        call_next: CallNext[CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        identity = _ctx(context).get_state("identity")
        tool_name = context.message.name
        args = dict(context.message.arguments or {})

        if identity is None:
            raise McpError(
                ErrorData(
                    code=_RPC_AUTH_REJECTED,
                    message=f"{ErrorCode.IDENTITY_UNKNOWN}: no identity in context",
                )
            )

        if not self._policy.is_tool_allowed(identity, tool_name):
            raise McpError(
                ErrorData(
                    code=_RPC_POLICY_REJECTED,
                    message=f"{ErrorCode.POLICY_REJECTED}: tool {tool_name!r} "
                    f"not allowed for identity {identity!r}",
                )
            )

        action = self._policy.hitl_decision(identity, tool_name)
        if action == HITLAction.REJECT:
            raise McpError(
                ErrorData(
                    code=_RPC_POLICY_REJECTED,
                    message=f"{ErrorCode.POLICY_REJECTED}: tool {tool_name!r} "
                    f"reject-listed for identity {identity!r}",
                )
            )

        if action == HITLAction.PUSH_APPROVE:
            # Read justification from args without removing it — the
            # FunctionTool's pydantic validator runs AFTER this middleware
            # and will reject if it's missing from the args. The
            # registered tool handler in server.py is what strips it
            # before forwarding to the upstream MCP.
            justification_raw = args.get("justification")
            justification = (
                justification_raw.strip()
                if isinstance(justification_raw, str)
                else ""
            )
            if not justification:
                raise McpError(
                    ErrorData(
                        code=_RPC_POLICY_REJECTED,
                        message=f"{ErrorCode.JUSTIFICATION_REQUIRED}: tool "
                        f"{tool_name!r} requires a non-empty 'justification' "
                        f"argument explaining why this call should be approved",
                    )
                )

            request_id = _ctx(context).get_state("request_id") or new_request_id()
            mcp_name = tool_name.split("_", 1)[0]
            # Build the approval request with args MINUS justification so
            # the notification body shows only the upstream tool's args
            # (justification is its own field on ApprovalRequest, rendered
            # as its own line above the args block).
            args_for_approval = {k: v for k, v in args.items() if k != "justification"}
            req = ApprovalRequest(
                request_id=request_id,
                identity=identity,
                mcp_name=mcp_name,
                tool=tool_name,
                justification=justification,
                args=args_for_approval,
                args_summary=_args_summary(args_for_approval),
            )
            wait_start = time.monotonic()
            result = await self._approver.request_approval(
                req, timeout_s=self._default_timeout_s
            )
            wait_ms = int((time.monotonic() - wait_start) * 1000)
            _ctx(context).set_state("hitl_decision", str(result))

            if result == ApprovalResult.REJECTED:
                self._fire_receipt(req, CallOutcome.REJECTED, None, wait_ms, None)
                raise McpError(
                    ErrorData(
                        code=_RPC_POLICY_REJECTED,
                        message=(
                            f"{ErrorCode.POLICY_HITL_REJECTED}: the operator "
                            f"explicitly rejected this call. This is a "
                            f"deliberate human decision, NOT a tool failure. "
                            f"Do not retry the same call — reconsider whether "
                            f"the action is appropriate, and if you do retry, "
                            f"provide a different justification that addresses "
                            f"why the prior request was likely declined."
                        ),
                    )
                )
            if result == ApprovalResult.TIMEOUT:
                self._fire_receipt(req, CallOutcome.TIMEOUT, None, wait_ms, None)
                raise McpError(
                    ErrorData(
                        code=_RPC_POLICY_REJECTED,
                        message=(
                            f"{ErrorCode.POLICY_HITL_TIMEOUT}: the operator did "
                            f"not respond within {self._default_timeout_s:.0f}s. "
                            f"This is a TIMEOUT, NOT a tool failure — the "
                            f"upstream tool was never called. The operator may "
                            f"have been away from their phone. You may retry "
                            f"the same call (the user will get a fresh push); "
                            f"consider whether the timing is appropriate."
                        ),
                    )
                )

            # APPROVED: run the upstream call, capture outcome + duration,
            # send the receipt, and return the result (or re-raise the error).
            exec_start = time.monotonic()
            try:
                tool_result = await call_next(context)
            except McpError as exc:
                exec_ms = int((time.monotonic() - exec_start) * 1000)
                self._fire_receipt(
                    req, CallOutcome.APPROVED_ERROR,
                    str(exc)[:300], wait_ms, exec_ms,
                )
                raise
            except Exception as exc:
                exec_ms = int((time.monotonic() - exec_start) * 1000)
                self._fire_receipt(
                    req, CallOutcome.APPROVED_ERROR,
                    f"{type(exc).__name__}: {exc}"[:300], wait_ms, exec_ms,
                )
                raise

            exec_ms = int((time.monotonic() - exec_start) * 1000)
            self._fire_receipt(
                req, CallOutcome.APPROVED_SUCCESS,
                _result_snippet(tool_result), wait_ms, exec_ms,
            )
            return tool_result

        # auto-approve path
        _ctx(context).set_state("hitl_decision", "auto-approve")
        return await call_next(context)

    def _fire_receipt(
        self,
        req: ApprovalRequest,
        outcome: CallOutcome,
        result_snippet: str | None,
        wait_ms: int,
        execution_ms: int | None,
    ) -> None:
        """Schedule a fire-and-forget receipt publish.

        Wrapping in create_task means the agent's response isn't blocked
        on the receipt publish; the publish runs concurrently. Errors in
        the approver's publish_outcome are swallowed inside the task.
        """
        try:
            # Intentional fire-and-forget: the receipt publish runs concurrently
            # and its errors are swallowed inside publish_outcome. The task is
            # short-lived; we don't retain a reference.
            asyncio.create_task(  # noqa: RUF006
                self._approver.publish_outcome(
                    req, outcome,
                    result_snippet=result_snippet,
                    wait_ms=wait_ms,
                    execution_ms=execution_ms,
                ),
                name=f"hitl-receipt-{req.request_id}",
            )
        except Exception:
            # Even create_task can fail if the loop is shutting down.
            # Don't let receipt machinery affect the actual response.
            logger.exception(
                "hitl middleware: failed to schedule receipt for "
                "tool=%s outcome=%s",
                req.tool, outcome,
            )


# ---------------------------------------------------------------------------
# ResourceReadMiddleware
# ---------------------------------------------------------------------------


class ResourceRouter(Protocol):
    """What :class:`ResourceReadMiddleware` needs from the hub."""

    def resolve_resource(self, hub_uri: str) -> ResourceRoute | None: ...

    async def read_resource(
        self,
        route: ResourceRoute,
        *,
        identity: str,
        request_context: dict[str, Any],
    ) -> list[ReadResourceContents]: ...


class ResourceReadMiddleware(Middleware):
    """Gate and answer ``resources/read`` for proxied upstream resources.

    Installed innermost, so it never calls ``call_next``: FastMCP's own
    read path returns one content block per read, but an upstream read may
    return several (text and blobs), and they are relayed unchanged.

    The read is allowed if any ``allowed_resources`` glob matches the hub
    URI, or the hub URI template it was read through. A disallowed read is
    refused the same way as a disallowed tool, whether the resource exists
    or not (no oracle).
    """

    def __init__(self, policy: Policy, router: ResourceRouter) -> None:
        self._policy = policy
        self._router = router

    async def on_read_resource(
        self,
        context: MiddlewareContext[ReadResourceRequestParams],
        call_next: CallNext[ReadResourceRequestParams, Sequence[ReadResourceContents]],
    ) -> Sequence[ReadResourceContents]:
        identity = _ctx(context).get_state("identity")
        if identity is None:
            raise McpError(
                ErrorData(
                    code=_RPC_AUTH_REJECTED,
                    message=f"{ErrorCode.IDENTITY_UNKNOWN}: no identity in context",
                )
            )
        uri = str(context.message.uri)
        route = self._router.resolve_resource(uri)
        names = route.policy_names if route is not None else (uri,)
        if not any(self._policy.is_resource_allowed(identity, n) for n in names):
            raise McpError(
                ErrorData(
                    code=_RPC_POLICY_REJECTED,
                    message=f"{ErrorCode.POLICY_REJECTED}: resource {uri!r} "
                    f"not allowed for identity {identity!r}",
                )
            )
        if route is None:
            raise McpError(
                ErrorData(code=_RPC_RESOURCE_NOT_FOUND, message=f"Unknown resource: {uri!r}")
            )
        request_context: dict[str, Any] = {}
        bearer_token = _ctx(context).get_state("bearer_token")
        if isinstance(bearer_token, str):
            request_context["bearer_token"] = bearer_token
        return await self._router.read_resource(
            route, identity=identity, request_context=request_context
        )


# ---------------------------------------------------------------------------
# AuditMiddleware
# ---------------------------------------------------------------------------


class AuditMiddleware(Middleware):
    """Emit one JSONL audit line per ``tools/call`` (and ``tools/list``).

    Captures: identity, request_id, tool, args_hash, decision, status,
    duration. Errors caught from later middleware are recorded as
    ``status=error`` with the error code.
    """

    def __init__(self, audit: Audit, policy: Policy) -> None:
        self._audit = audit
        self._policy = policy

    async def on_list_tools(
        self,
        context: MiddlewareContext[ListToolsRequest],
        call_next: CallNext[ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        start = time.monotonic()
        try:
            tools = await call_next(context)
            self._emit(
                context,
                method="tools/list",
                status="ok",
                duration_s=time.monotonic() - start,
            )
            return tools
        except McpError as exc:
            self._emit(
                context,
                method="tools/list",
                status="error",
                duration_s=time.monotonic() - start,
                error_code=str(exc),
            )
            raise

    async def on_call_tool(
        self,
        context: MiddlewareContext[CallToolRequestParams],
        call_next: CallNext[CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        start = time.monotonic()
        tool_name = context.message.name
        args = dict(context.message.arguments or {})
        try:
            result = await call_next(context)
            self._emit(
                context,
                method="tools/call",
                status="ok",
                duration_s=time.monotonic() - start,
                tool=tool_name,
                args_hash=hash_args(args),
            )
            return result
        except McpError as exc:
            self._emit(
                context,
                method="tools/call",
                status="error",
                duration_s=time.monotonic() - start,
                tool=tool_name,
                args_hash=hash_args(args),
                error_code=_extract_error_code(exc),
            )
            raise

    async def on_list_resources(
        self,
        context: MiddlewareContext[ListResourcesRequest],
        call_next: CallNext[ListResourcesRequest, Sequence[Resource]],
    ) -> Sequence[Resource]:
        return await self._audited(context, "resources/list", call_next)

    async def on_list_resource_templates(
        self,
        context: MiddlewareContext[ListResourceTemplatesRequest],
        call_next: CallNext[ListResourceTemplatesRequest, Sequence[ResourceTemplate]],
    ) -> Sequence[ResourceTemplate]:
        return await self._audited(context, "resources/templates/list", call_next)

    async def on_read_resource(
        self,
        context: MiddlewareContext[ReadResourceRequestParams],
        call_next: CallNext[ReadResourceRequestParams, Sequence[ReadResourceContents]],
    ) -> Sequence[ReadResourceContents]:
        return await self._audited(
            context, "resources/read", call_next, uri=str(context.message.uri)
        )

    async def _audited(
        self,
        context: MiddlewareContext[Any],
        method: str,
        call_next: CallNext[Any, _R],
        *,
        uri: str | None = None,
    ) -> _R:
        """Run ``call_next`` and emit one line: ok, or error with its code.

        Logs the hub URI, never the content.
        """
        start = time.monotonic()
        try:
            result = await call_next(context)
        except Exception as exc:
            self._emit(
                context,
                method=method,
                status="error",
                duration_s=time.monotonic() - start,
                uri=uri,
                error_code=(
                    _extract_error_code(exc)
                    if isinstance(exc, McpError)
                    else ErrorCode.INTERNAL_ERROR
                ),
            )
            raise
        self._emit(
            context, method=method, status="ok", duration_s=time.monotonic() - start, uri=uri
        )
        return result

    def _emit(
        self,
        context: MiddlewareContext[Any],
        *,
        method: str,
        status: str,
        duration_s: float,
        tool: str | None = None,
        uri: str | None = None,
        args_hash: str | None = None,
        error_code: str | None = None,
    ) -> None:
        identity = _ctx(context).get_state("identity")
        request_id = _ctx(context).get_state("request_id") or "no-request-id"
        decision = _ctx(context).get_state("hitl_decision")
        if tool:
            fanout: str | None = self._policy.mcp_name_for_tool(tool)
        elif uri:
            fanout = self._policy.mcp_name_for_resource(uri)
        else:
            fanout = None
        line = AuditLine(
            ts=now_iso(),
            request_id=request_id,
            method=method,
            status=status,
            identity=identity,
            tool=tool,
            uri=uri,
            args_hash=args_hash,
            decision=decision,
            fanout=fanout,
            duration_ms=int(duration_s * 1000),
            error_code=error_code,
        )
        self._audit.emit(line)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _result_snippet(tool_result: Any, max_len: int = 280) -> str | None:
    """Extract a short, human-readable snippet from a tool's response.

    Used by HITLMiddleware to populate the receipt body for
    approved-success outcomes. Returns ``None`` if no readable text is
    discoverable; the receipt then renders without a result line.

    FastMCP tool results take a few shapes (CallToolResult,
    StructuredResult, plain str, etc.). This walks the common cases
    defensively — a malformed result MUST NOT crash the receipt path.
    """
    try:
        # Plain string return from a registered handler.
        if isinstance(tool_result, str):
            text = tool_result
        else:
            content = getattr(tool_result, "content", None)
            if content and len(content) > 0:
                first = content[0]
                text = getattr(first, "text", None) or str(first)
            else:
                text = str(tool_result)
        if not text:
            return None
        text = text.strip()
        if len(text) > max_len:
            text = text[: max_len - 1] + "…"
        return text
    except Exception:
        return None


def _args_summary(args: dict[str, Any], max_len: int = 200) -> str:
    """Compact human-readable rendering of args for ntfy push body."""
    try:
        s = json.dumps(args, separators=(",", ": "), default=repr)
    except (TypeError, ValueError):
        s = repr(args)
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return s


def _extract_error_code(exc: McpError) -> str:
    """Pull the leading ``ERROR_CODE:`` token out of the MCP error message."""
    msg = str(exc)
    if ":" in msg:
        head, _, _ = msg.partition(":")
        head = head.strip()
        if head.replace("_", "").isalnum():
            return head
    return "INTERNAL_ERROR"
