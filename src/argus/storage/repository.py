"""
Repository: the only module that talks SQL.

Everything above this layer works with plain `Transaction` objects and
small summary dataclasses, which keeps the analyzers, replay engine and
UI testable without a database.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, selectinload

from argus.analyzer.leads import Lead as FindingData
from argus.analyzer.parameters import extract_parameters
from argus.config import Settings
from argus.proxy.cookies import parse_cookie_header, parse_set_cookie
from argus.proxy.models import (
    CapturedRequest,
    CapturedResponse,
    Transaction,
    WebSocketMessageData,
)
from argus.search.filters import SearchFilters
from argus.storage import models as m
from argus.storage.database import Database

DEFAULT_PROJECT = "default"


@dataclass
class RequestSummary:
    id: int
    timestamp: float
    method: str
    scheme: str
    host: str
    path: str
    query: str
    status: int | None
    duration_ms: float | None
    size: int
    content_type: str
    error: str | None
    is_websocket: bool

    @property
    def full_path(self) -> str:
        return self.path + (f"?{self.query}" if self.query else "")


@dataclass
class ProjectInfo:
    id: int
    name: str
    notes: str
    created_at: float
    request_count: int
    active: bool
    scope_hosts: list[str] | None = None  # None = inherit the global config value
    extra_headers: dict[str, str] | None = None  # None = inherit the global config value


class Repository:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    # ------------------------------------------------------------ projects

    def ensure_default_project(self) -> int:
        with self.db.session() as s:
            p = s.scalar(select(m.Project).where(m.Project.name == DEFAULT_PROJECT))
            if p is None:
                p = m.Project(name=DEFAULT_PROJECT)
                s.add(p)
                s.flush()
            if self._meta_get(s, "active_project_id") is None:
                self._meta_set(s, "active_project_id", str(p.id))
            return p.id

    @staticmethod
    def _meta_get(s: Session, key: str) -> str | None:
        row = s.get(m.Meta, key)
        return row.value if row else None

    @staticmethod
    def _meta_set(s: Session, key: str, value: str) -> None:
        row = s.get(m.Meta, key)
        if row:
            row.value = value
        else:
            s.add(m.Meta(key=key, value=value))

    def active_project_id(self) -> int:
        with self.db.session() as s:
            v = self._meta_get(s, "active_project_id")
        return int(v) if v else self.ensure_default_project()

    def create_project(
        self, name: str, notes: str = "",
        scope_hosts: list[str] | None = None, extra_headers: dict[str, str] | None = None,
    ) -> int:
        name = name.strip()
        if not name:
            raise ValueError("project name cannot be empty")
        with self.db.session() as s:
            if s.scalar(select(m.Project).where(m.Project.name == name)):
                raise ValueError(f"project '{name}' already exists")
            p = m.Project(
                name=name, notes=notes,
                scope_hosts=json.dumps(scope_hosts) if scope_hosts is not None else None,
                extra_headers=json.dumps(extra_headers) if extra_headers is not None else None,
            )
            s.add(p)
            s.flush()
            return p.id

    def update_project(
        self, name: str, notes: str | None = None,
        scope_hosts: list[str] | None = None, extra_headers: dict[str, str] | None = None,
        clear_scope: bool = False, clear_headers: bool = False,
    ) -> None:
        """Edit an existing project's notes and/or per-project scope/header overrides.

        Passing `scope_hosts`/`extra_headers` sets that override; `clear_scope`/
        `clear_headers` resets it back to "inherit the global config value".
        """
        with self.db.session() as s:
            p = s.scalar(select(m.Project).where(m.Project.name == name))
            if p is None:
                raise KeyError(f"no such project: '{name}'")
            if notes is not None:
                p.notes = notes
            if clear_scope:
                p.scope_hosts = None
            elif scope_hosts is not None:
                p.scope_hosts = json.dumps(scope_hosts)
            if clear_headers:
                p.extra_headers = None
            elif extra_headers is not None:
                p.extra_headers = json.dumps(extra_headers)

    def project_id_by_name(self, name: str) -> int:
        with self.db.session() as s:
            p = s.scalar(select(m.Project).where(m.Project.name == name))
            if p is None:
                raise KeyError(f"no such project: '{name}'")
            return p.id

    def set_active_project(self, name: str) -> int:
        pid = self.project_id_by_name(name)
        with self.db.session() as s:
            self._meta_set(s, "active_project_id", str(pid))
        return pid

    @staticmethod
    def _to_info(p: m.Project, request_count: int, active: bool) -> ProjectInfo:
        return ProjectInfo(
            p.id, p.name, p.notes, p.created_at, request_count, active,
            scope_hosts=json.loads(p.scope_hosts) if p.scope_hosts else None,
            extra_headers=json.loads(p.extra_headers) if p.extra_headers else None,
        )

    def list_projects(self) -> list[ProjectInfo]:
        active = self.active_project_id()
        with self.db.session() as s:
            counts = dict(
                s.execute(select(m.Request.project_id, func.count()).group_by(m.Request.project_id)).all()
            )
            return [
                self._to_info(p, counts.get(p.id, 0), p.id == active)
                for p in s.scalars(select(m.Project).order_by(m.Project.id))
            ]

    def get_project(self, name: str) -> ProjectInfo:
        """Fetch one project's info (including its scope/header overrides) by name."""
        with self.db.session() as s:
            p = s.scalar(select(m.Project).where(m.Project.name == name))
            if p is None:
                raise KeyError(f"no such project: '{name}'")
            n = s.scalar(select(func.count()).select_from(m.Request).where(m.Request.project_id == p.id)) or 0
            active = self._meta_get(s, "active_project_id") == str(p.id)
            return self._to_info(p, n, active)

    def get_project_by_id(self, pid: int) -> ProjectInfo:
        with self.db.session() as s:
            p = s.get(m.Project, pid)
            if p is None:
                raise KeyError(f"no such project id: {pid}")
            n = s.scalar(select(func.count()).select_from(m.Request).where(m.Request.project_id == p.id)) or 0
            active = self._meta_get(s, "active_project_id") == str(p.id)
            return self._to_info(p, n, active)

    def delete_project(self, name: str) -> int:
        """Delete a project and all its traffic. Returns number of requests removed.

        Deleting 'default' is allowed (it is not structurally special — it
        will be silently recreated, empty, the next time a project is
        needed, e.g. because nothing is active). This lets you wipe every
        project and start completely clean under a new name.
        """
        pid = self.project_id_by_name(name)
        with self.db.session() as s:
            paths = self._body_paths(s, m.Request.project_id == pid)
            n = s.scalar(select(func.count()).select_from(m.Request).where(m.Request.project_id == pid)) or 0
            s.execute(delete(m.Project).where(m.Project.id == pid))
            if self._meta_get(s, "active_project_id") == str(pid):
                remaining = s.scalar(select(m.Project).order_by(m.Project.id))
                if remaining is not None:
                    self._meta_set(s, "active_project_id", str(remaining.id))
                else:
                    self._meta_set(s, "active_project_id", str(self.ensure_default_project()))
        self._gc_body_files(paths)
        return n

    # ------------------------------------------------------------- bodies

    def _store_body(self, data: bytes) -> tuple[bytes | None, str | None]:
        if not data:
            return None, None
        if len(data) <= self.settings.max_inline_body_bytes:
            return data, None
        digest = hashlib.sha256(data).hexdigest()
        rel = f"{digest[:2]}/{digest}"
        dest = self.settings.bodies_dir / rel
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.chmod(tmp, 0o600)
            tmp.replace(dest)
        return None, rel

    def read_body(self, blob: bytes | None, path: str | None, limit: int | None = None) -> bytes:
        if blob is not None:
            return blob[:limit] if limit else blob
        if path:
            with open(self.settings.bodies_dir / path, "rb") as f:
                return f.read(limit) if limit else f.read()
        return b""

    def iter_body_chunks(self, blob: bytes | None, path: str | None, chunk: int = 65536) -> Iterator[bytes]:
        """Stream a body without loading a large file fully into memory."""
        if blob is not None:
            yield blob
        elif path:
            with open(self.settings.bodies_dir / path, "rb") as f:
                while data := f.read(chunk):
                    yield data

    def _body_paths(self, s: Session, req_cond) -> set[str]:
        paths = {p for p in s.scalars(select(m.Request.body_path).where(req_cond, m.Request.body_path.is_not(None)))}
        paths |= {
            p for p in s.scalars(
                select(m.Response.body_path)
                .join(m.Request, m.Request.id == m.Response.request_id)
                .where(req_cond, m.Response.body_path.is_not(None))
            )
        }
        return paths

    def _gc_body_files(self, paths: set[str]) -> None:
        """Delete body files that no remaining row references."""
        with self.db.session() as s:
            for rel in paths:
                still = s.scalar(select(func.count()).select_from(m.Request).where(m.Request.body_path == rel)) or 0
                still += s.scalar(select(func.count()).select_from(m.Response).where(m.Response.body_path == rel)) or 0
                if not still:
                    try:
                        (self.settings.bodies_dir / rel).unlink()
                    except FileNotFoundError:
                        pass

    # ------------------------------------------------------- transactions

    def save_transaction(self, txn: Transaction, project_id: int | None = None, flow_id: str = "") -> int:
        pid = project_id or self.active_project_id()
        r = txn.request
        with self.db.session() as s:
            body, body_path = self._store_body(r.body)
            req = m.Request(
                project_id=pid, flow_id=flow_id, timestamp=r.timestamp_start or time.time(),
                method=r.method, scheme=r.scheme, host=r.host, port=r.port, path=r.path,
                query=r.query, url=r.url, http_version=r.http_version,
                body=body, body_path=body_path, body_size=r.body_size,
                body_truncated=r.body_truncated, content_type=txn.content_type,
                client_ip=txn.client_ip, duration_ms=txn.duration_ms, error=txn.error,
                is_websocket=txn.is_websocket,
            )
            s.add(req)
            s.flush()
            for i, (k, v) in enumerate(r.headers):
                s.add(m.Header(request_id=req.id, direction="request", name=k, name_lc=k.lower(), value=v, position=i))
                if k.lower() == "cookie":
                    for cn, cv in parse_cookie_header(v):
                        s.add(m.Cookie(request_id=req.id, direction="request", name=cn, value=cv))
            for p in extract_parameters(txn):
                s.add(m.Parameter(request_id=req.id, location=p.location, name=p.name, value=p.value))

            if txn.response is not None:
                rs = txn.response
                rbody, rpath = self._store_body(rs.body)
                s.add(m.Response(
                    request_id=req.id, status_code=rs.status_code, reason=rs.reason,
                    http_version=rs.http_version, body=rbody, body_path=rpath,
                    body_size=rs.body_size, body_truncated=rs.body_truncated,
                    timestamp_start=rs.timestamp_start, timestamp_end=rs.timestamp_end,
                ))
                for i, (k, v) in enumerate(rs.headers):
                    s.add(m.Header(request_id=req.id, direction="response", name=k, name_lc=k.lower(), value=v, position=i))
                    if k.lower() == "set-cookie" and (parsed := parse_set_cookie(v)):
                        s.add(m.Cookie(request_id=req.id, direction="response", name=parsed[0], value=parsed[1], attributes=parsed[2]))
            return req.id

    def save_ws_message(self, request_id: int, msg: WebSocketMessageData) -> None:
        with self.db.session() as s:
            s.add(m.WebSocketMessage(
                request_id=request_id, direction=msg.direction, kind=msg.kind,
                length=msg.length, timestamp=msg.timestamp, preview=msg.preview,
            ))

    def list_ws_messages(self, request_id: int, limit: int = 500) -> list[m.WebSocketMessage]:
        with self.db.session() as s:
            return list(s.scalars(
                select(m.WebSocketMessage).where(m.WebSocketMessage.request_id == request_id)
                .order_by(m.WebSocketMessage.id).limit(limit)
            ))

    def _to_transaction(self, req: m.Request, body_limit: int | None) -> Transaction:
        rh = sorted((h for h in req.headers if h.direction == "request"), key=lambda h: h.position)
        sh = sorted((h for h in req.headers if h.direction == "response"), key=lambda h: h.position)
        response = None
        if req.response is not None:
            rs = req.response
            response = CapturedResponse(
                status_code=rs.status_code, reason=rs.reason, http_version=rs.http_version,
                headers=[(h.name, h.value) for h in sh],
                body=self.read_body(rs.body, rs.body_path, body_limit),
                body_size=rs.body_size, body_truncated=rs.body_truncated,
                timestamp_start=rs.timestamp_start, timestamp_end=rs.timestamp_end,
            )
        return Transaction(
            id=req.id, project_id=req.project_id,
            request=CapturedRequest(
                method=req.method, scheme=req.scheme, host=req.host, port=req.port,
                path=req.path, query=req.query, url=req.url, http_version=req.http_version,
                headers=[(h.name, h.value) for h in rh],
                body=self.read_body(req.body, req.body_path, body_limit),
                body_size=req.body_size, body_truncated=req.body_truncated,
                timestamp_start=req.timestamp,
            ),
            response=response, duration_ms=req.duration_ms, content_type=req.content_type,
            client_ip=req.client_ip, error=req.error, is_websocket=req.is_websocket,
        )

    _EAGER = (selectinload(m.Request.response), selectinload(m.Request.headers))

    def get_transaction(self, request_id: int, body_limit: int | None = None) -> Transaction | None:
        with self.db.session() as s:
            req = s.scalar(select(m.Request).options(*self._EAGER).where(m.Request.id == request_id))
            return self._to_transaction(req, body_limit) if req else None

    def iter_transactions(
        self,
        project_id: int | None = None,
        filters: SearchFilters | None = None,
        body_limit: int | None = 200_000,
        batch: int = 200,
        ids: list[int] | None = None,
    ) -> Iterator[Transaction]:
        """Stream full transactions in id order, `batch` at a time."""
        pid = project_id or self.active_project_id()
        last = 0
        while True:
            with self.db.session() as s:
                stmt = (
                    select(m.Request).options(*self._EAGER)
                    .outerjoin(m.Response, m.Response.request_id == m.Request.id)
                    .where(m.Request.project_id == pid, m.Request.id > last)
                )
                if ids is not None:
                    stmt = stmt.where(m.Request.id.in_(ids))
                if filters:
                    stmt = filters.apply(stmt)
                rows = list(s.scalars(stmt.order_by(m.Request.id).limit(batch)))
                txns = [self._to_transaction(r, body_limit) for r in rows]
            if not txns:
                return
            yield from txns
            last = txns[-1].id or last

    def list_summaries(
        self,
        filters: SearchFilters | None = None,
        project_id: int | None = None,
        limit: int = 100,
        offset: int = 0,
        after_id: int | None = None,
        newest_first: bool = True,
        extra_conditions: list | None = None,
    ) -> list[RequestSummary]:
        pid = project_id or self.active_project_id()
        stmt = (
            select(m.Request, m.Response.status_code, m.Response.body_size)
            .outerjoin(m.Response, m.Response.request_id == m.Request.id)
            .where(m.Request.project_id == pid)
        )
        if after_id is not None:
            stmt = stmt.where(m.Request.id > after_id)
        if filters:
            stmt = filters.apply(stmt)
        for cond in extra_conditions or []:
            stmt = stmt.where(cond)
        stmt = stmt.order_by(m.Request.id.desc() if newest_first else m.Request.id).limit(limit).offset(offset)
        with self.db.session() as s:
            return [
                RequestSummary(
                    id=r.id, timestamp=r.timestamp, method=r.method, scheme=r.scheme, host=r.host,
                    path=r.path, query=r.query, status=status, duration_ms=r.duration_ms,
                    size=size or 0, content_type=r.content_type, error=r.error,
                    is_websocket=r.is_websocket,
                )
                for r, status, size in s.execute(stmt).all()
            ]

    def count_requests(self, project_id: int | None = None) -> int:
        pid = project_id or self.active_project_id()
        with self.db.session() as s:
            return s.scalar(select(func.count()).select_from(m.Request).where(m.Request.project_id == pid)) or 0

    def delete_request(self, request_id: int) -> bool:
        with self.db.session() as s:
            if s.get(m.Request, request_id) is None:
                return False
            paths = self._body_paths(s, m.Request.id == request_id)
            s.execute(delete(m.Request).where(m.Request.id == request_id))
        self._gc_body_files(paths)
        return True

    def request_project_id(self, request_id: int) -> int | None:
        with self.db.session() as s:
            r = s.get(m.Request, request_id)
            return r.project_id if r else None

    # ---------------------------------------------------- tags / findings

    def add_tag(self, request_id: int, name: str) -> None:
        with self.db.session() as s:
            if not s.scalar(select(m.Tag).where(m.Tag.request_id == request_id, m.Tag.name == name)):
                s.add(m.Tag(request_id=request_id, name=name))

    def tags_for(self, request_id: int) -> list[str]:
        with self.db.session() as s:
            return list(s.scalars(select(m.Tag.name).where(m.Tag.request_id == request_id)))

    def replace_findings(self, project_id: int, findings: list[FindingData], source: str = "analysis") -> int:
        with self.db.session() as s:
            s.execute(delete(m.Finding).where(m.Finding.project_id == project_id, m.Finding.source == source))
            for f in findings:
                s.add(m.Finding(
                    project_id=project_id, request_id=f.request_id, source=source,
                    category=f.category, title=f.title, detail=f.detail, severity=f.severity,
                ))
        return len(findings)

    def list_findings(self, project_id: int | None = None, category: str | None = None) -> list[m.Finding]:
        pid = project_id or self.active_project_id()
        with self.db.session() as s:
            stmt = select(m.Finding).where(m.Finding.project_id == pid).order_by(m.Finding.id)
            if category:
                stmt = stmt.where(m.Finding.category == category)
            return list(s.scalars(stmt))

    # ------------------------------------------------------------- replay

    def save_replay(
        self, project_id: int, original_request_id: int | None, method: str, url: str,
        request_headers: list[tuple[str, str]], request_body: bytes,
        status_code: int | None, response_headers: list[tuple[str, str]], response_body: bytes,
        duration_ms: float | None, error: str | None, edits: str,
    ) -> int:
        with self.db.session() as s:
            rec = m.ReplayRecord(
                project_id=project_id, original_request_id=original_request_id, method=method,
                url=url, request_headers=json.dumps(request_headers), request_body=request_body or None,
                status_code=status_code, response_headers=json.dumps(response_headers),
                response_body=response_body or None, duration_ms=duration_ms, error=error, edits=edits,
            )
            s.add(rec)
            s.flush()
            return rec.id

    def get_replay(self, replay_id: int) -> m.ReplayRecord | None:
        with self.db.session() as s:
            return s.get(m.ReplayRecord, replay_id)

    def list_replays(self, project_id: int | None = None, limit: int = 50) -> list[m.ReplayRecord]:
        pid = project_id or self.active_project_id()
        with self.db.session() as s:
            return list(s.scalars(
                select(m.ReplayRecord).where(m.ReplayRecord.project_id == pid)
                .order_by(m.ReplayRecord.id.desc()).limit(limit)
            ))

    def replay_times_since(self, since_ts: float) -> list[float]:
        """Timestamps of recent replays, oldest first (persistent rate limiting)."""
        with self.db.session() as s:
            return list(s.scalars(
                select(m.ReplayRecord.created_at).where(m.ReplayRecord.created_at >= since_ts)
                .order_by(m.ReplayRecord.created_at)
            ))

    def count_replays_since(self, since_ts: float) -> int:
        """Used for persistent (cross-process) replay rate limiting."""
        with self.db.session() as s:
            return s.scalar(
                select(func.count()).select_from(m.ReplayRecord).where(m.ReplayRecord.created_at >= since_ts)
            ) or 0

    # ------------------------------------------------------------- backup

    def backup(self, dest: Path, include_bodies: bool = False) -> Path:
        """Consistent online backup using SQLite's backup API."""
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        src = sqlite3.connect(self.db.path)
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        os.chmod(dest, 0o600)
        if include_bodies and self.settings.bodies_dir.exists():
            shutil.copytree(self.settings.bodies_dir, dest.with_name(dest.name + ".bodies"), dirs_exist_ok=True)
        return dest


def open_repository(settings: Settings) -> Repository:
    """Open (creating/upgrading if needed) the database for `settings`."""
    settings.ensure_dirs()
    os.chmod(settings.data_dir, 0o700)
    db = Database(settings.db_path)
    db.init()
    repo = Repository(db, settings)
    repo.ensure_default_project()
    return repo
