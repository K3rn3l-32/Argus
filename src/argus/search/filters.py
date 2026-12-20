"""
Search filters, expressed as SQLAlchemy conditions so they run in SQLite
against persisted traffic (not just whatever is on screen).
"""

from __future__ import annotations

from dataclasses import dataclass

import re
import shlex
import time
from datetime import datetime

from sqlalchemy import Select, Text, and_, cast, exists, func, or_, select

from argus.storage.models import Header, Parameter, Request, Response


def parse_status(expr: str) -> tuple[int, int]:
    """'403' -> (403,403); '4xx' or '4' -> (400,499)."""
    e = expr.strip().lower()
    if len(e) == 3 and e.isdigit():
        n = int(e)
        return n, n
    if e and e[0].isdigit() and (e[1:] in ("", "xx")):
        base = int(e[0]) * 100
        return base, base + 99
    raise ValueError(f"invalid status filter {expr!r} (use 403, 4xx or 4)")


@dataclass
class SearchFilters:
    host: str | None = None
    method: str | None = None
    status: str | None = None
    url_contains: str | None = None
    since: float | None = None
    until: float | None = None
    header: str | None = None  # substring of a header name OR value (either direction)
    param: str | None = None  # substring of a parameter name OR value
    request_body: str | None = None
    response_body: str | None = None
    text: str | None = None  # anywhere: URL, headers, params, request/response body

    def is_empty(self) -> bool:
        return not self.conditions()

    def describe(self) -> str:
        parts = [f"{k}={v}" for k, v in self.__dict__.items() if v not in (None, "")]
        return " ".join(parts) or "none"

    def conditions(self) -> list:
        c = []
        if self.host:
            h = self.host.strip().lower()
            h = h[2:] if h.startswith("*.") else h.lstrip(".")
            c.append(or_(
                func.lower(Request.host) == h,
                func.lower(Request.host).endswith("." + h, autoescape=True),
            ))
        if self.method:
            c.append(func.upper(Request.method) == self.method.upper())
        if self.status:
            lo, hi = parse_status(self.status)
            c.append(and_(Response.status_code >= lo, Response.status_code <= hi))
        if self.url_contains:
            c.append(Request.url.contains(self.url_contains, autoescape=True))
        if self.since is not None:
            c.append(Request.timestamp >= self.since)
        if self.until is not None:
            c.append(Request.timestamp <= self.until)
        if self.header:
            c.append(_header_match(self.header))
        if self.param:
            c.append(_param_match(self.param))
        if self.request_body:
            c.append(_body_match(Request.body, self.request_body))
        if self.response_body:
            c.append(_body_match(Response.body, self.response_body))
        if self.text:
            t = self.text
            c.append(or_(
                Request.url.contains(t, autoescape=True),
                _header_match(t),
                _param_match(t),
                _body_match(Request.body, t),
                _body_match(Response.body, t),
            ))
        return c

    def apply(self, stmt: Select) -> Select:
        for cond in self.conditions():
            stmt = stmt.where(cond)
        return stmt


# Body, header and parameter conditions below assume the statement selects
# from Request and outer-joins Response (as the repository always does).
# SQLite's LIKE is case-insensitive for ASCII. Bodies stored in files
# (larger than max_inline_body_bytes) are not searchable by design.


def _header_match(needle: str):
    return exists(
        select(Header.id).where(
            Header.request_id == Request.id,
            or_(
                Header.name_lc.contains(needle.lower(), autoescape=True),
                Header.value.contains(needle, autoescape=True),
            ),
        )
    )


def _param_match(needle: str):
    return exists(
        select(Parameter.id).where(
            Parameter.request_id == Request.id,
            or_(
                Parameter.name.contains(needle, autoescape=True),
                Parameter.value.contains(needle, autoescape=True),
            ),
        )
    )


def _body_match(column, needle: str):
    return cast(column, Text).contains(needle, autoescape=True)


_KEYS = {
    "host": "host", "method": "method", "status": "status", "url": "url_contains",
    "header": "header", "param": "param", "req": "request_body", "request": "request_body",
    "res": "response_body", "response": "response_body", "text": "text",
}


def parse_filter_expr(expr: str) -> SearchFilters:
    """Parse 'host=example.com method=POST status=4xx token' into filters.

    key=value tokens set that field; any bare words are joined into a
    free-text search. Quote values containing spaces: text="two words".
    """
    f = SearchFilters()
    free: list[str] = []
    for tok in shlex.split(expr):
        key, sep, value = tok.partition("=")
        if sep and key.lower() in _KEYS:
            setattr(f, _KEYS[key.lower()], value)
        elif sep and key.lower() not in _KEYS and key.isalpha() and len(key) < 12 and not value.startswith(("/", "http")):
            raise ValueError(f"unknown filter '{key}' (valid: {', '.join(sorted(_KEYS))})")
        else:
            free.append(tok)
    if free:
        f.text = " ".join(free)
    f.conditions()  # validate status expression early
    return f


_REL = re.compile(r"^(\d+)\s*([smhdw])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_time(expr: str, now: float | None = None) -> float:
    """Parse '2h', '30m', '7d' (relative to now) or an ISO date/datetime (local time)."""
    e = expr.strip()
    m = _REL.match(e.lower())
    if m:
        return (now if now is not None else time.time()) - int(m.group(1)) * _UNIT[m.group(2)]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(e, fmt).timestamp()
        except ValueError:
            continue
    raise ValueError(f"invalid time {expr!r} (use 2h, 7d, 2026-11-13 or '2026-11-13 14:30')")
