"""
Scope matching.

Used in two places:
  * the replay engine (hard block on out-of-scope active requests), and
  * optionally the capture addon (`capture_scope_only`).

Matching is suffix based, never substring based: "example.com" matches
"example.com" and "api.example.com" but NOT "notexample.com" or
"example.com.evil.net". "*.example.com" matches subdomains only.
"""

from __future__ import annotations

from urllib.parse import urlsplit


class ScopeViolation(Exception):
    """Raised when an active action targets a host outside configured scope."""


def _normalize(pattern: str) -> tuple[str, bool]:
    p = pattern.strip().lower().rstrip(".")
    if p.startswith("*."):
        return p[2:], True  # wildcard: subdomains only
    return p.lstrip("."), False


def host_in_scope(host: str, patterns: list[str]) -> bool:
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return False
    for raw in patterns:
        base, subdomains_only = _normalize(raw)
        if not base:
            continue
        if subdomains_only:
            if host.endswith("." + base):
                return True
        elif host == base or host.endswith("." + base):
            return True
    return False


def url_in_scope(url: str, patterns: list[str]) -> bool:
    return host_in_scope(urlsplit(url).hostname or "", patterns)


def require_in_scope(url: str, patterns: list[str]) -> None:
    if not patterns:
        raise ScopeViolation(
            "No in-scope hosts are configured. Add them to "
            "~/.argus/config.toml (in_scope_hosts = [...]) before "
            "sending any active request."
        )
    if not url_in_scope(url, patterns):
        host = urlsplit(url).hostname
        raise ScopeViolation(
            f"Refusing to send a request to '{host}': it is not in the "
            f"configured scope {patterns}."
        )
