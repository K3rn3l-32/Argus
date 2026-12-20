"""Interesting-response analysis: status codes, sensitive content, size anomalies."""

from __future__ import annotations

import re
import statistics
from collections import defaultdict

from argus.analyzer.endpoints import is_static, normalize_path
from argus.analyzer.leads import Lead
from argus.proxy.models import Transaction

_STATUS_NOTES = {
    401: ("auth-required", "low", "Authentication boundary. Compare behaviour with and without a valid session."),
    403: ("forbidden", "medium", "Access-control boundary. Compare with a higher-privileged account: is it enforced on every method and path variant?"),
    404: ("not-found", "info", "Unexpected 404 on an API path may indicate removed, hidden or ID-dependent resources."),
    429: ("rate-limited", "info", "Rate limiting is in place here — note the limits before any further testing."),
}
_SERVER_ERROR = ("server-error", "medium", "Server error. Read the body for stack traces or internal details; try to understand what input triggered it.")

_CONTENT_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("stack-trace", "Stack trace or framework error page", re.compile(
        r"Traceback \(most recent call last\)|java\.lang\.\w+(?:Exception|Error)|System\.\w+Exception|"
        r"\bat [\w.$]+\([\w.]+:\d+\)|Whitelabel Error Page|Fatal error:.*on line \d+|Unhandled Exception")),
    ("sql-error", "Database error message", re.compile(
        r"SQLSTATE\[|You have an error in your SQL syntax|\bORA-\d{5}\b|PG::\w+Error|psycopg2\.\w+Error|"
        r"Microsoft OLE DB|sqlite3\.\w+Error|unterminated quoted string")),
    ("internal-ip", "Internal IP address", re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")),
    ("file-path", "Server file-system path", re.compile(
        r"(?:/var/www/|/home/\w+/|/usr/local/|/opt/\w+/|C:\\\\(?:inetpub|Users|Windows)\\\\)[^\s\"'<>]{3,}")),
    ("debug-flag", "Debug mode flag enabled", re.compile(r'"debug"\s*:\s*true|"is_?debug"\s*:\s*true', re.I)),
]
_SCAN_LIMIT = 100_000
MIN_SAMPLES_FOR_ANOMALY = 4


class ResponseAnalyzer:
    name = "responses"

    def __init__(self) -> None:
        self._status: dict[tuple[str, str, int], list] = {}  # -> [count, sample id]
        self._content: dict[tuple[str, str], list] = {}  # (host, kind) -> [count, sample id, endpoint]
        self._sizes: dict[tuple[str, str, str], list[tuple[int, int | None]]] = defaultdict(list)

    def feed(self, txn: Transaction) -> None:
        res = txn.response
        if res is None:
            return
        r = txn.request
        pattern = normalize_path(r.path)
        if is_static(r.path):
            return

        if res.status_code in _STATUS_NOTES or res.status_code >= 500:
            slot = self._status.setdefault((r.host, f"{r.method} {pattern}", res.status_code), [0, txn.id])
            slot[0] += 1

        ctype = txn.content_type.lower()
        if res.body and any(t in ctype for t in ("json", "html", "text/plain", "xml")) and "javascript" not in ctype:
            text = res.body[:_SCAN_LIMIT].decode("utf-8", errors="replace")
            for kind, _title, pat in _CONTENT_PATTERNS:
                if pat.search(text):
                    slot = self._content.setdefault((r.host, kind), [0, txn.id, f"{r.method} {pattern}"])
                    slot[0] += 1

        if res.status_code < 400:
            self._sizes[(r.method, r.host, pattern)].append((res.body_size, txn.id))

    def finish(self) -> list[Lead]:
        leads: list[Lead] = []
        for (host, ep, code), (count, rid) in sorted(self._status.items()):
            cat, sev, advice = _STATUS_NOTES.get(code, _SERVER_ERROR)
            leads.append(Lead(f"response:{cat}", f"HTTP {code} on {ep} ({host})", f"{count} response(s). {advice}", sev, rid))

        titles = {k: t for k, t, _ in _CONTENT_PATTERNS}
        for (host, kind), (count, rid, ep) in sorted(self._content.items()):
            sev = "medium" if kind in ("stack-trace", "sql-error") else "low"
            leads.append(Lead(f"content:{kind}", f"{titles[kind]} in responses from {host}",
                              f"{count} response(s), e.g. {ep}. Information disclosure leads need real sensitivity to be reportable.", sev, rid))

        for (method, host, ep), points in sorted(self._sizes.items()):
            if len(points) < MIN_SAMPLES_FOR_ANOMALY:
                continue
            med = statistics.median(s for s, _ in points)
            if med < 500:
                continue
            for size, rid in points:
                if size > med * 3 and size - med > 1024:
                    leads.append(Lead("response:size-anomaly", f"Unusually large response on {method} {host}{ep}",
                                      f"{size} bytes vs a typical {int(med)} — may be returning extra or other users' data.", "medium", rid))
                elif size < med / 4:
                    leads.append(Lead("response:size-anomaly", f"Unusually small response on {method} {host}{ep}",
                                      f"{size} bytes vs a typical {int(med)} — different code path or error?", "low", rid))
        return leads
