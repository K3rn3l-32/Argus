"""
SQLAlchemy schema.

Table creation is driven by storage/migrations.py (versioned), not by a
blanket create_all(), so schema changes are explicit and testable.
"""

from __future__ import annotations

import time

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Meta(Base):
    __tablename__ = "meta"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    # Per-project overrides, JSON-encoded; NULL means "use the global
    # ~/.argus/config.toml value". Lets each engagement/program pin
    # its own in-scope hosts and required legal/research headers so a
    # mistaken project switch can't send traffic somewhere out of scope.
    scope_hosts: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list[str]
    extra_headers: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON dict[str, str]


class Request(Base):
    __tablename__ = "requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    flow_id: Mapped[str] = mapped_column(String(64), default="")
    timestamp: Mapped[float] = mapped_column(Float, index=True)
    method: Mapped[str] = mapped_column(String(16), index=True)
    scheme: Mapped[str] = mapped_column(String(8))
    host: Mapped[str] = mapped_column(String(255), index=True)
    port: Mapped[int] = mapped_column(Integer)
    path: Mapped[str] = mapped_column(Text, index=True)
    query: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(Text)
    http_version: Mapped[str] = mapped_column(String(16), default="")
    body: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    body_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    body_size: Mapped[int] = mapped_column(Integer, default=0)
    body_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    content_type: Mapped[str] = mapped_column(String(255), default="")
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_websocket: Mapped[bool] = mapped_column(Boolean, default=False)

    response: Mapped["Response | None"] = relationship(
        back_populates="request", uselist=False, cascade="all, delete-orphan", passive_deletes=True
    )
    headers: Mapped[list["Header"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    cookies: Mapped[list["Cookie"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    parameters: Mapped[list["Parameter"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    tags: Mapped[list["Tag"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)


class Response(Base):
    __tablename__ = "responses"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(
        ForeignKey("requests.id", ondelete="CASCADE"), unique=True
    )
    status_code: Mapped[int] = mapped_column(Integer, index=True)
    reason: Mapped[str] = mapped_column(String(128), default="")
    http_version: Mapped[str] = mapped_column(String(16), default="")
    body: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    body_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    body_size: Mapped[int] = mapped_column(Integer, default=0)
    body_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    timestamp_start: Mapped[float] = mapped_column(Float, default=0.0)
    timestamp_end: Mapped[float] = mapped_column(Float, default=0.0)

    request: Mapped[Request] = relationship(back_populates="response")


class Header(Base):
    __tablename__ = "headers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("requests.id", ondelete="CASCADE"), index=True)
    direction: Mapped[str] = mapped_column(String(8))  # "request" | "response"
    name: Mapped[str] = mapped_column(String(255))
    name_lc: Mapped[str] = mapped_column(String(255), index=True)
    value: Mapped[str] = mapped_column(Text)
    position: Mapped[int] = mapped_column(Integer, default=0)  # preserves original order


class Cookie(Base):
    __tablename__ = "cookies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("requests.id", ondelete="CASCADE"), index=True)
    direction: Mapped[str] = mapped_column(String(8))  # "request" (Cookie) | "response" (Set-Cookie)
    name: Mapped[str] = mapped_column(String(255), index=True)
    value: Mapped[str] = mapped_column(Text)
    attributes: Mapped[str] = mapped_column(Text, default="")  # Set-Cookie flags


class Parameter(Base):
    __tablename__ = "parameters"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("requests.id", ondelete="CASCADE"), index=True)
    location: Mapped[str] = mapped_column(String(16))  # query | body | json | cookie
    name: Mapped[str] = mapped_column(String(255), index=True)
    value: Mapped[str] = mapped_column(String(300), default="")


class Tag(Base):
    __tablename__ = "tags"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("requests.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64), index=True)


class Finding(Base):
    """A potential investigation lead. Never a confirmed vulnerability."""

    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    request_id: Mapped[int | None] = mapped_column(
        ForeignKey("requests.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source: Mapped[str] = mapped_column(String(32), default="analysis")  # analysis | manual
    category: Mapped[str] = mapped_column(String(48), index=True)
    title: Mapped[str] = mapped_column(String(255))
    detail: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(8), default="info")  # info | low | medium | high (lead strength)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class WebSocketMessage(Base):
    __tablename__ = "websocket_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("requests.id", ondelete="CASCADE"), index=True)
    direction: Mapped[str] = mapped_column(String(8))
    kind: Mapped[str] = mapped_column(String(16))
    length: Mapped[int] = mapped_column(Integer)
    timestamp: Mapped[float] = mapped_column(Float)
    preview: Mapped[str] = mapped_column(Text, default="")


class ReplayRecord(Base):
    """A replayed request. Kept separate from original captured traffic."""

    __tablename__ = "replay_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    original_request_id: Mapped[int | None] = mapped_column(
        ForeignKey("requests.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    method: Mapped[str] = mapped_column(String(16))
    url: Mapped[str] = mapped_column(Text)
    request_headers: Mapped[str] = mapped_column(Text, default="[]")  # JSON [[name, value], ...]
    request_body: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_headers: Mapped[str] = mapped_column(Text, default="[]")
    response_body: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    edits: Mapped[str] = mapped_column(Text, default="")  # human-readable summary of changes
