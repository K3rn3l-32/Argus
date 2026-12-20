"""WebSocket helpers: convert mitmproxy messages into storable metadata."""

from __future__ import annotations

from argus.proxy.models import WebSocketMessageData

PREVIEW_BYTES = 2048


def message_to_data(msg) -> WebSocketMessageData:
    """`msg` is a mitmproxy.websocket.WebSocketMessage (or duck-typed twin)."""
    content: bytes = msg.content if isinstance(msg.content, bytes) else str(msg.content).encode()
    opcode = getattr(msg.type, "name", str(msg.type)).lower()
    kind = "text" if opcode == "text" else "binary" if opcode == "binary" else opcode
    return WebSocketMessageData(
        direction="client" if msg.from_client else "server",
        kind=kind,
        length=len(content),
        timestamp=float(msg.timestamp),
        preview=content[:PREVIEW_BYTES].decode("utf-8", errors="replace") if kind == "text" else "",
    )
