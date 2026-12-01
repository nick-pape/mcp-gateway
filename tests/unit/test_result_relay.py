"""The hub relays an upstream tools/call result without dropping blocks.

One text block stays a plain string (unchanged behaviour); several blocks or
non-text ones (image, resource_link) are relayed as they came.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from mcp.types import ImageContent, ResourceLink, TextContent

from mcp_hub.audit import Audit
from mcp_hub.policy import Policy
from mcp_hub.server import Hub, _relay_result

REPO_ROOT = Path(__file__).resolve().parents[2]
PNG_B64 = "iVBORw0KGgo="


def test_single_text_block_stays_a_string() -> None:
    assert _relay_result({"content": [{"type": "text", "text": "ok"}]}) == "ok"


def test_text_image_and_link_are_all_relayed() -> None:
    out = _relay_result(
        {
            "content": [
                {"type": "text", "text": "Image generated: https://x/a.png"},
                {"type": "resource_link", "uri": "https://x/a.png", "name": "a.png",
                 "mimeType": "image/png"},
                {"type": "image", "data": PNG_B64, "mimeType": "image/png"},
            ]
        }
    )
    assert not isinstance(out, str)
    a, b, c = out.content
    assert isinstance(a, TextContent) and a.text.startswith("Image generated")
    assert isinstance(b, ResourceLink) and str(b.uri) == "https://x/a.png"
    assert isinstance(c, ImageContent) and c.data == PNG_B64
    assert out.structured_content == {"result": "Image generated: https://x/a.png"}


def test_several_text_blocks_are_all_kept() -> None:
    out = _relay_result({"content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]})
    assert not isinstance(out, str)
    assert [b.text for b in out.content] == ["a", "b"]  # type: ignore[union-attr]
    assert out.structured_content == {"result": "a\nb"}


def test_malformed_content_falls_back_to_json() -> None:
    assert _relay_result({"content": [{"type": "image"}]}) == '{"content":[{"type":"image"}]}'


def test_empty_content_falls_back_to_json() -> None:
    assert _relay_result({"content": []}) == '{"content":[]}'


class _ImageFanout:
    mcp_name = "image"
    identities = ("agent",)

    async def call(self, *, identity: str, request: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": 1, "result": {"content": [
            {"type": "text", "text": "url"},
            {"type": "image", "data": PNG_B64, "mimeType": "image/png"},
        ]}}


class _Ctx:
    def get_state(self, key: str) -> Any:
        return {"identity": "agent"}.get(key)


async def test_registered_tool_returns_image_block(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("fastmcp.server.dependencies.get_context", lambda: _Ctx())
    hub = Hub(
        policy=Policy.from_yaml(REPO_ROOT / "policy.example.minimal.yaml"),
        secret_backend=MagicMock(), approver=MagicMock(), validator=MagicMock(),
        audit=Audit(), runtime_dir=Path("/tmp"),
    )
    hub._register_one_tool(
        "image", _ImageFanout(),  # type: ignore[arg-type]
        {"name": "generate", "description": "d",
         "inputSchema": {"type": "object", "properties": {"prompt": {"type": "string"}}}},
    )
    tool = await hub.mcp._tool_manager.get_tool("image_generate")
    result = await tool.run({"prompt": "fox"})
    kinds = [b.type for b in result.content]
    assert kinds == ["text", "image"]
    assert result.structured_content == {"result": "url"}


def test_inline_image_marker_becomes_an_image_block() -> None:
    """A text-only upstream (Home Assistant) hands over a picture as an
    [IMAGE:data:...] marker; it is relayed as an image block, not base64 text."""
    text = '{"card": "card2", "snapshot": "[IMAGE:data:image/jpeg;base64,/9j/4AAQ+x=]"}'
    out = _relay_result({"content": [{"type": "text", "text": text}]})
    assert not isinstance(out, str)
    t, img = out.content
    assert isinstance(t, TextContent) and "[image 1 attached]" in t.text and "base64" not in t.text
    assert isinstance(img, ImageContent) and img.mimeType == "image/jpeg" and img.data == "/9j/4AAQ+x="


def test_text_without_inline_image_is_unchanged() -> None:
    assert _relay_result({"content": [{"type": "text", "text": "see [IMAGE:/tmp/a.png]"}]}) == "see [IMAGE:/tmp/a.png]"


def test_inline_images_are_capped() -> None:
    marker = "[IMAGE:data:image/png;base64,iVBORw0KGgo=]"
    out = _relay_result({"content": [{"type": "text", "text": marker * 6}]})
    assert not isinstance(out, str)
    assert sum(isinstance(b, ImageContent) for b in out.content) == 4
    first = out.content[0]
    assert isinstance(first, TextContent) and "omitted" in first.text
