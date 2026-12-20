"""Minimal, forgiving cookie parsing (http.cookies chokes on real-world input)."""

from __future__ import annotations


def parse_cookie_header(value: str) -> list[tuple[str, str]]:
    """Parse a request `Cookie:` header into (name, value) pairs.

    Accepts ';' separators and, for tolerance of recorded data, ', '
    between pairs that look like `name=value`.
    """
    out: list[tuple[str, str]] = []
    for part in value.replace(", ", "; ").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, _, val = part.partition("=")
        if name.strip():
            out.append((name.strip(), val.strip()))
    return out


def parse_set_cookie(value: str) -> tuple[str, str, str] | None:
    """Parse a `Set-Cookie:` header into (name, value, attributes)."""
    first, _, attrs = value.partition(";")
    if "=" not in first:
        return None
    name, _, val = first.partition("=")
    if not name.strip():
        return None
    return name.strip(), val.strip(), attrs.strip()
