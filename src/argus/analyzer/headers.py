"""Security-header observations (CSP, HSTS, X-Frame-Options, ...).

These are hardening observations. Many bug bounty programs list missing
headers as out of scope unless they lead to a concrete attack, so every
lead says so. They are aggregated per host, never one per response.
"""

from __future__ import annotations

import re

from argus.analyzer.leads import Lead
from argus.proxy.models import Transaction, header_value

NOTE = " Hardening observation: many programs exclude this unless you can show real impact."
SIX_MONTHS = 15_552_000


class HeaderAnalyzer:
    name = "headers"

    def __init__(self) -> None:
        # (host, issue-key) -> (count, sample request id, detail)
        self._issues: dict[tuple[str, str], list] = {}

    def _flag(self, host: str, key: str, title: str, detail: str, severity: str, rid: int | None) -> None:
        slot = self._issues.setdefault((host, key), [0, rid, title, detail, severity])
        slot[0] += 1

    def feed(self, txn: Transaction) -> None:
        res = txn.response
        if res is None or res.status_code in (204, 304) or txn.is_websocket:
            return
        h, rid, host = res.headers, txn.id, txn.request.host
        ctype = (header_value(h, "content-type") or "").lower()
        is_html = "text/html" in ctype

        csp = header_value(h, "content-security-policy")
        if is_html:
            if not csp:
                self._flag(host, "csp-missing", f"No Content-Security-Policy on HTML pages ({host})",
                           "No CSP means no browser-enforced second line of defence against XSS." + NOTE, "info", rid)
            else:
                weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp]
                if re.search(r"(script-src|default-src)[^;]*\s\*(\s|;|$)", csp):
                    weak.append("wildcard source")
                if weak:
                    self._flag(host, "csp-weak", f"Weak Content-Security-Policy on {host}: {', '.join(weak)}",
                               f"Policy: {csp[:160]}" + NOTE, "low", rid)
            if not header_value(h, "x-frame-options") and not (csp and "frame-ancestors" in csp):
                self._flag(host, "framing", f"No clickjacking protection on {host}",
                           "Neither X-Frame-Options nor CSP frame-ancestors is set. Only matters if a sensitive "
                           "action can be performed in one click." + NOTE, "info", rid)

        if txn.request.scheme == "https":
            hsts = header_value(h, "strict-transport-security")
            if not hsts:
                self._flag(host, "hsts-missing", f"No Strict-Transport-Security on {host}",
                           "HTTPS responses without HSTS allow SSL-stripping on first visit." + NOTE, "info", rid)
            else:
                m = re.search(r"max-age=(\d+)", hsts, re.I)
                if m and int(m.group(1)) < SIX_MONTHS:
                    self._flag(host, "hsts-short", f"Short HSTS max-age on {host} ({m.group(1)}s)",
                               "Recommended is at least 6 months (15552000s)." + NOTE, "info", rid)

        if (header_value(h, "x-content-type-options") or "").lower() != "nosniff" and (is_html or "javascript" in ctype or "json" in ctype):
            self._flag(host, "nosniff", f"X-Content-Type-Options: nosniff missing on {host}",
                       "Allows MIME sniffing of responses." + NOTE, "info", rid)

        rp = (header_value(h, "referrer-policy") or "").lower()
        if is_html and (not rp or rp in ("unsafe-url", "no-referrer-when-downgrade")):
            self._flag(host, "referrer", f"Referrer-Policy missing or permissive on {host}",
                       "Full URLs (including tokens in query strings) may leak to third parties." + NOTE, "info", rid)

    def finish(self) -> list[Lead]:
        out = []
        for (host, key), (count, rid, title, detail, sev) in sorted(self._issues.items()):
            out.append(Lead(f"header:{key}", title, f"Seen on {count} response(s). {detail}", sev, rid))
        return out
