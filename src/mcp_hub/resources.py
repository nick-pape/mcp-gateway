"""Read-only resource proxying: the hub URI scheme and upstream plumbing.

Each upstream's resources and resource templates are listed by the hub
under **hub URIs**: the upstream URI with the MCP name and a ``+`` in
front, ``<mcp>+<upstream-uri>``.

==========================  ==========================================
upstream (``heb``)          hub
==========================  ==========================================
``heb://cart``              ``heb+heb://cart``
``todos://view{?person}``   ``vikunja+todos://view{?person}`` (template)
==========================  ==========================================

The prefix turns the upstream scheme into a URI scheme of its own
(``heb+heb``), so the hub URI is still a valid URI. It is reversible:
MCP names can't contain ``+`` (the policy loader rejects it), so the text
before the first ``+`` is the MCP and the rest is the upstream URI, even
when the upstream scheme has a ``+`` itself (``git+ssh://``).

Reads go to the upstream with the original URI, as the caller's identity.
Subscriptions (``resources/subscribe``) are not proxied.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any

from fastmcp.resources import Resource, ResourceTemplate
from mcp.server.lowlevel.helper_types import ReadResourceContents

HUB_URI_SEPARATOR = "+"

# An MCP name must be usable as the start of a URI scheme (RFC 3986:
# ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ), minus "+", which is our
# separator). Lowercase only: URI parsing lowercases schemes, and the hub
# URI must stay byte-identical to what policy globs are written against.
_SCHEME_SAFE_MCP_NAME = re.compile(r"^[a-z][a-z0-9.-]*$")


def is_scheme_safe(mcp_name: str) -> bool:
    """True if ``mcp_name`` can prefix a hub URI unchanged."""
    return bool(_SCHEME_SAFE_MCP_NAME.match(mcp_name))


def to_hub_uri(mcp_name: str, upstream_uri: str) -> str:
    """``heb``, ``heb://cart`` → ``heb+heb://cart`` (templates the same way)."""
    return f"{mcp_name}{HUB_URI_SEPARATOR}{upstream_uri}"


def from_hub_uri(hub_uri: str) -> tuple[str, str]:
    """``heb+heb://cart`` → (``heb``, ``heb://cart``)."""
    mcp_name, sep, upstream = hub_uri.partition(HUB_URI_SEPARATOR)
    if not sep or not mcp_name or not upstream or ":" in mcp_name:
        raise ValueError(f"not a hub resource URI: {hub_uri!r}")
    return mcp_name, upstream


# ---------------------------------------------------------------------------
# URI templates (RFC 6570)
# ---------------------------------------------------------------------------

_EXPRESSION = re.compile(r"\{([^}]*)\}")

# What one expression may expand to, per operator. Permissive on purpose:
# the hub only decides "does this URI belong to that template"; the
# upstream parses the variables itself.
_OPERATOR_PATTERNS = {
    "+": r".*",
    "#": r"(?:#.*)?",
    ".": r"(?:\.[^/?#]*)*",
    "/": r"(?:/[^?#]*)?",
    ";": r"(?:;[^/?#]*)*",
    "?": r"(?:\?[^#]*)?",
    "&": r"(?:&[^#]*)?",
}


def _template_regex(template: str) -> re.Pattern[str]:
    pattern = ""
    pos = 0
    for m in _EXPRESSION.finditer(template):
        pattern += re.escape(template[pos : m.start()])
        body = m.group(1)
        op = body[:1]
        if op in _OPERATOR_PATTERNS:
            pattern += _OPERATOR_PATTERNS[op]
        elif body.endswith("*"):
            pattern += r"[^?#]*"  # exploded: may span path segments
        else:
            pattern += r"[^/?#]*"  # simple: one segment
        pos = m.end()
    pattern += re.escape(template[pos:])
    return re.compile(pattern)


def uri_template_matches(template: str, uri: str) -> bool:
    """True if ``uri`` is an expansion of the RFC 6570 ``template``."""
    return _template_regex(template).fullmatch(uri) is not None


# ---------------------------------------------------------------------------
# FastMCP components (listing only; reads go through ResourceReadMiddleware)
# ---------------------------------------------------------------------------


class ProxiedResource(Resource):
    """An upstream resource, listed by the hub under its hub URI."""

    mcp_name: str
    upstream_uri: str

    async def read(self) -> str | bytes:
        # FastMCP's own read path keeps one content block per read; the
        # hub's ResourceReadMiddleware answers every read instead.
        raise RuntimeError(f"{self.uri} is read through the hub's ResourceReadMiddleware")


class ProxiedResourceTemplate(ResourceTemplate):
    """An upstream resource template, listed under its hub URI template."""

    mcp_name: str
    upstream_uri_template: str

    def matches(self, uri: str) -> dict[str, Any] | None:
        # FastMCP's matcher only knows {var}, {var*} and {?q} (and raises on
        # other RFC 6570 operators); ours accepts them all.
        return {} if uri_template_matches(self.uri_template, uri) else None


@dataclass(frozen=True)
class ResourceRoute:
    """Where a hub URI read goes.

    ``policy_names`` are the hub names an ``allowed_resources`` glob may
    match to allow the read: the hub URI, plus the hub URI template when
    the read goes through a template.
    """

    mcp_name: str
    upstream_uri: str
    policy_names: tuple[str, ...]


def contents_from_upstream(result: dict[str, Any]) -> list[ReadResourceContents]:
    """Turn an upstream ``resources/read`` result into hub read contents.

    Text stays text, blobs become bytes (FastMCP base64-encodes them again
    on the way out), and each block keeps its own ``mimeType``.
    """
    contents = result.get("contents")
    if not isinstance(contents, list):
        raise ValueError("malformed upstream resource contents: no contents list")
    out: list[ReadResourceContents] = []
    for item in contents:
        if not isinstance(item, dict):
            raise ValueError("malformed upstream resource contents: item is not an object")
        mime_type = item.get("mimeType") if isinstance(item.get("mimeType"), str) else None
        meta = item.get("_meta") if isinstance(item.get("_meta"), dict) else None
        if isinstance(item.get("text"), str):
            out.append(ReadResourceContents(content=item["text"], mime_type=mime_type, meta=meta))
        elif isinstance(item.get("blob"), str):
            try:
                data = base64.b64decode(item["blob"], validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError("malformed upstream resource contents: bad base64") from exc
            out.append(ReadResourceContents(content=data, mime_type=mime_type, meta=meta))
        else:
            raise ValueError("malformed upstream resource contents: neither text nor blob")
    return out


__all__ = [
    "HUB_URI_SEPARATOR",
    "ProxiedResource",
    "ProxiedResourceTemplate",
    "ResourceRoute",
    "contents_from_upstream",
    "from_hub_uri",
    "is_scheme_safe",
    "to_hub_uri",
    "uri_template_matches",
]
