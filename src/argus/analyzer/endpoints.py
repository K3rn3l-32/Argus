"""Endpoint discovery: unique paths, methods, API patterns, repeated calls."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from argus.analyzer.leads import Lead
from argus.proxy.models import Transaction

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-=]{20,}$")
_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
               ".ttf", ".map", ".webp", ".mp4", ".webm", ".mp3", ".pdf", ".avif", ".lottie")
_API_HINT = re.compile(r"/(api|rest|graphql|rpc|gql|v\d+)(/|$)", re.I)

REPEATED_THRESHOLD = 10


def normalize_segment(seg: str) -> str:
    if seg.isdigit():
        return "{id}"
    if _UUID.match(seg):
        return "{uuid}"
    if _HEX.match(seg):
        return "{hex}"
    if _TOKENISH.match(seg) and re.search(r"\d", seg) and re.search(r"[A-Za-z]", seg):
        return "{token}"
    return seg


def normalize_path(path: str) -> str:
    parts = [normalize_segment(p) for p in path.split("/")]
    return "/".join(parts) or "/"


def is_static(path: str) -> bool:
    p = path.lower()
    return p.endswith(_STATIC_EXT) or "/_next/static/" in p or "/_next/image" in p


def is_api(path: str, content_type: str) -> bool:
    return bool(_API_HINT.search(path)) or "json" in content_type.lower() or "graphql" in content_type.lower()


@dataclass
class EndpointInfo:
    host: str
    pattern: str
    methods: Counter = field(default_factory=Counter)
    statuses: Counter = field(default_factory=Counter)
    count: int = 0
    is_api: bool = False
    sample_id: int | None = None

    @property
    def repeated(self) -> bool:
        return self.count >= REPEATED_THRESHOLD


class EndpointAnalyzer:
    name = "endpoints"

    def __init__(self, include_static: bool = False) -> None:
        self.include_static = include_static
        self.endpoints: dict[tuple[str, str], EndpointInfo] = {}

    def feed(self, txn: Transaction) -> None:
        r = txn.request
        if not self.include_static and is_static(r.path):
            return
        key = (r.host, normalize_path(r.path))
        info = self.endpoints.get(key)
        if info is None:
            info = self.endpoints[key] = EndpointInfo(host=r.host, pattern=key[1], sample_id=txn.id)
        info.count += 1
        info.methods[r.method] += 1
        if txn.response is not None:
            info.statuses[txn.response.status_code] += 1
        if is_api(r.path, txn.content_type):
            info.is_api = True

    def sorted(self, host: str | None = None, api_only: bool = False) -> list[EndpointInfo]:
        rows = [e for e in self.endpoints.values()
                if (not host or e.host == host or e.host.endswith("." + host)) and (e.is_api or not api_only)]
        return sorted(rows, key=lambda e: (e.host, e.pattern))

    def finish(self) -> list[Lead]:
        leads = []
        for e in self.sorted():
            if e.is_api and e.repeated:
                leads.append(Lead(
                    "repeated-endpoint",
                    f"API endpoint called {e.count} times: {e.host}{e.pattern}",
                    "Polled or paginated endpoints are good places to compare behaviour across accounts and parameters.",
                    "info", e.sample_id,
                ))
        return leads
