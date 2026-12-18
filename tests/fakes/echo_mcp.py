"""Minimal stdio MCP for testing the Fanout module.

Implements just enough of the MCP protocol — ``initialize``,
``tools/list``, ``tools/call``, ``resources/list``,
``resources/templates/list``, ``resources/read`` — to drive the Fanout
end-to-end without depending on FastMCP. The single tool, ``echo``, returns
its input plus the value of ``$ECHO_SECRET`` so tests can verify
per-identity secret isolation (each child process gets its own
``ECHO_SECRET`` value).

Resources (read-only):

- ``echo://static/greeting`` — text, includes the per-identity secret
- ``echo://static/logo`` — one blob (``image/png``) plus one text block
- ``echo://client/initialize`` — JSON of the ``initialize`` params the
  client sent (so tests can check the declared capabilities)
- template ``echo://user/{name}`` — JSON naming ``name`` and the secret

Tool-list changes (for the hub's tool refresh): with ``$ECHO_TOOLS_FILE``
set, ``tools/list`` returns the JSON list in that file (re-read on every
call) instead of the single ``echo`` tool. Calling ``echo`` with text
``__list_changed__`` writes a ``notifications/tools/list_changed`` line
before the response.

Framing: newline-delimited JSON, per the MCP spec for stdio transport.
Run as a script: ``python -m tests.fakes.echo_mcp`` or
``python tests/fakes/echo_mcp.py``.

Pure stdlib; no third-party deps. This file must remain importable as
both a script and a module so the test runner and Fanout can both
spawn it.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from typing import Any


def _read_secret() -> str:
    """Return the per-process secret marker.

    Prefers ``$ECHO_SECRET_FILE`` (Fanout production pattern: token written
    to a file by the parent, env var holds the path). Falls back to
    ``$ECHO_SECRET`` (direct env-value, used by simpler tests).
    """
    path = os.environ.get("ECHO_SECRET_FILE")
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return "<no secret file>"
    return os.environ.get("ECHO_SECRET", "<no secret>")


# 8 bytes that are not valid UTF-8, so a blob can't be confused with text.
LOGO_BYTES = b"\x89PNG\r\n\x1a\n"

_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "echo://static/greeting",
        "name": "greeting",
        "description": "A greeting that names the caller's secret",
        "mimeType": "text/plain",
    },
    {
        "uri": "echo://static/logo",
        "name": "logo",
        "description": "A tiny binary blob plus a caption",
        "mimeType": "image/png",
    },
    {
        "uri": "echo://client/initialize",
        "name": "client-initialize",
        "description": "The initialize params this server received",
        "mimeType": "application/json",
    },
]

_TEMPLATES: list[dict[str, Any]] = [
    {
        "uriTemplate": "echo://user/{name}",
        "name": "user",
        "description": "A per-user record",
        "mimeType": "application/json",
    },
]

# The params of the last ``initialize`` request (one per process).
_INIT_PARAMS: dict[str, Any] = {}


def _read_resource(uri: str) -> list[dict[str, Any]] | None:
    """Contents for ``uri``, or None when there is no such resource."""
    secret = _read_secret()
    if uri == "echo://static/greeting":
        return [{"uri": uri, "mimeType": "text/plain", "text": f"hello|secret:{secret}"}]
    if uri == "echo://static/logo":
        return [
            {
                "uri": uri,
                "mimeType": "image/png",
                "blob": base64.b64encode(LOGO_BYTES).decode(),
            },
            {"uri": uri, "mimeType": "text/plain", "text": "caption"},
        ]
    if uri == "echo://client/initialize":
        return [{"uri": uri, "mimeType": "application/json", "text": json.dumps(_INIT_PARAMS)}]
    prefix = "echo://user/"
    if uri.startswith(prefix) and "/" not in uri[len(prefix) :]:
        body = {"name": uri[len(prefix) :], "secret": secret}
        return [{"uri": uri, "mimeType": "application/json", "text": json.dumps(body)}]
    return None


def _ok(msg_id: object, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _err(msg_id: object, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def handle(request: dict[str, Any]) -> dict[str, Any]:
    method = request.get("method")
    msg_id = request.get("id")

    if method == "initialize":
        _INIT_PARAMS.clear()
        _INIT_PARAMS.update(request.get("params") or {})
        return _ok(
            msg_id,
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {"name": "echo", "version": "0.0.0"},
            },
        )

    if method == "tools/list":
        tools_file = os.environ.get("ECHO_TOOLS_FILE")
        if tools_file and os.path.exists(tools_file):
            with open(tools_file, encoding="utf-8") as f:
                return _ok(msg_id, {"tools": json.loads(f.read())})
        return _ok(
            msg_id,
            {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo back the input plus the value of $ECHO_SECRET",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                            "required": ["text"],
                        },
                    }
                ]
            },
        )

    if method == "tools/call":
        params = request.get("params", {})
        if params.get("name") != "echo":
            return _err(msg_id, -32601, f"unknown tool: {params.get('name')!r}")
        text = params.get("arguments", {}).get("text", "")
        # Include the per-identity secret marker so tests can assert
        # isolation. Two ways to receive the secret:
        #   ECHO_SECRET_FILE — file path (the Fanout-style production pattern)
        #   ECHO_SECRET      — direct env value (simpler test-only pattern)
        secret = _read_secret()
        return _ok(
            msg_id,
            {"content": [{"type": "text", "text": f"echo:{text}|secret:{secret}"}]},
        )

    if method == "resources/list":
        return _ok(msg_id, {"resources": _RESOURCES})

    if method == "resources/templates/list":
        return _ok(msg_id, {"resourceTemplates": _TEMPLATES})

    if method == "resources/read":
        uri = str(request.get("params", {}).get("uri", ""))
        contents = _read_resource(uri)
        if contents is None:
            return _err(msg_id, -32002, f"Resource not found: {uri}")
        return _ok(msg_id, {"contents": contents})

    return _err(msg_id, -32601, f"unknown method: {method!r}")


def main() -> int:
    # Newline-delimited JSON-RPC. Read until EOF.
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request: dict[str, Any] = json.loads(line)
        except json.JSONDecodeError:
            # Real MCP servers MUST NOT write to stdout for non-protocol
            # output — log to stderr and skip.
            print(f"echo_mcp: invalid JSON on stdin: {line!r}", file=sys.stderr)
            continue
        # Per JSON-RPC: messages without an "id" are notifications and
        # MUST NOT receive a response. Unknown notifications are
        # silently ignored (real MCP servers behave the same way).
        if "id" not in request:
            continue
        response = handle(request)
        params = request.get("params") or {}
        if request.get("method") == "tools/call" and (params.get("arguments") or {}).get(
            "text"
        ) == "__list_changed__":
            note = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
            sys.stdout.write(json.dumps(note) + "\n")
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
