"""
Plain data models for captured traffic.

These are what the proxy produces and what storage persists. They are
deliberately independent of mitmproxy and SQLAlchemy so every layer can
be tested with synthetic data.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

HeaderList = list[tuple[str, str]]


class CapturedRequest(BaseModel):
    method: str
    scheme: str
    host: str
    port: int
    path: str  # path only, no query string
    query: str = ""  # raw query string, without leading "?"
    url: str
    http_version: str = "HTTP/1.1"
    headers: HeaderList = Field(default_factory=list)
    body: bytes = b""
    body_size: int = 0  # true size on the wire, even if body was not stored
    body_truncated: bool = False
    timestamp_start: float = 0.0


class CapturedResponse(BaseModel):
    status_code: int
    reason: str = ""
    http_version: str = "HTTP/1.1"
    headers: HeaderList = Field(default_factory=list)
    body: bytes = b""
    body_size: int = 0
    body_truncated: bool = False
    timestamp_start: float = 0.0
    timestamp_end: float = 0.0


class WebSocketMessageData(BaseModel):
    direction: Literal["client", "server"]
    kind: str  # "text" | "binary" | other opcode name
    length: int
    timestamp: float
    preview: str = ""  # first bytes of the payload, decoded leniently


class Transaction(BaseModel):
    """One request and (usually) its response."""

    id: int | None = None  # set once persisted
    project_id: int | None = None
    request: CapturedRequest
    response: CapturedResponse | None = None
    duration_ms: float | None = None
    content_type: str = ""
    client_ip: str | None = None
    error: str | None = None
    is_websocket: bool = False


def header_value(headers: HeaderList, name: str) -> str | None:
    """Case-insensitive lookup of the first header with this name."""
    lname = name.lower()
    for k, v in headers:
        if k.lower() == lname:
            return v
    return None


def is_texty(content_type: str) -> bool:
    """True for content types that are safe/meaningful to treat as text."""
    ct = content_type.lower()
    return any(t in ct for t in ("text", "json", "xml", "javascript", "html", "x-www-form-urlencoded", "graphql"))
