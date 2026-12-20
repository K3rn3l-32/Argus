"""
Versioned schema migrations.

The applied version lives in the `meta` table (key `schema_version`).
Each migration is idempotent and runs inside one transaction, so a
crash mid-upgrade can't leave a half-applied schema behind.
"""

from __future__ import annotations

from typing import Callable

from sqlalchemy import Connection, text

from argus.storage.models import Base

Migration = Callable[[Connection], None]


def _create(conn: Connection, *tables: str) -> None:
    for t in tables:
        Base.metadata.tables[t].create(conn, checkfirst=True)


def _v1_core_tables(conn: Connection) -> None:
    _create(conn, "projects", "requests", "responses", "headers", "cookies", "parameters", "tags")


def _v2_findings_websocket_replay(conn: Connection) -> None:
    _create(conn, "findings", "websocket_messages", "replay_records")


def _v3_composite_indexes(conn: Connection) -> None:
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_requests_project_host ON requests (project_id, host)"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_requests_project_ts ON requests (project_id, timestamp)"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_headers_name_value ON headers (name_lc, direction)"))


def _v4_project_scope_and_headers(conn: Connection) -> None:
    cols = {row[1] for row in conn.execute(text("PRAGMA table_info(projects)")).fetchall()}
    if "scope_hosts" not in cols:
        conn.execute(text("ALTER TABLE projects ADD COLUMN scope_hosts TEXT"))
    if "extra_headers" not in cols:
        conn.execute(text("ALTER TABLE projects ADD COLUMN extra_headers TEXT"))


MIGRATIONS: list[tuple[int, str, Migration]] = [
    (1, "core tables", _v1_core_tables),
    (2, "findings, websocket messages, replay records", _v2_findings_websocket_replay),
    (3, "composite search indexes", _v3_composite_indexes),
    (4, "per-project scope and extra-headers overrides", _v4_project_scope_and_headers),
]

LATEST_VERSION = MIGRATIONS[-1][0]


def current_version(conn: Connection) -> int:
    conn.execute(text("CREATE TABLE IF NOT EXISTS meta (key VARCHAR(64) PRIMARY KEY, value TEXT)"))
    row = conn.execute(text("SELECT value FROM meta WHERE key='schema_version'")).fetchone()
    return int(row[0]) if row else 0


def migrate(conn: Connection, target: int | None = None) -> list[int]:
    """Apply pending migrations up to `target` (default latest).

    Returns the list of versions that were applied.
    """
    target = LATEST_VERSION if target is None else target
    applied: list[int] = []
    version = current_version(conn)
    for v, _desc, fn in MIGRATIONS:
        if v <= version or v > target:
            continue
        fn(conn)
        conn.execute(
            text("INSERT INTO meta (key, value) VALUES ('schema_version', :v) "
                 "ON CONFLICT(key) DO UPDATE SET value=:v"),
            {"v": str(v)},
        )
        applied.append(v)
    return applied
