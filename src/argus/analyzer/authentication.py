"""Authentication intelligence: login/logout endpoints, auth headers, session cookies."""

from __future__ import annotations

import re
from collections import defaultdict

from argus.analyzer.endpoints import normalize_path
from argus.analyzer.leads import Lead
from argus.proxy.cookies import parse_set_cookie
from argus.proxy.models import Transaction

_LOGIN = re.compile(r"(login|log-in|signin|sign-in|authenticate|/auth\b|sso|/session\b|/sessions\b|identifier-first)", re.I)
_LOGOUT = re.compile(r"(logout|log-out|signout|sign-out)", re.I)
_AUTH_RELATED = re.compile(r"(oauth|/token\b|whoami|userinfo|/me\b|refresh|password|reset|verify|otp|2fa|mfa|/saml|openid|callback)", re.I)
_SESSION_COOKIE = re.compile(r"(sess|sid\b|auth|token|jwt|login|csrf|xsrf|identity)", re.I)
_AUTH_HEADERS = ("authorization", "x-api-key", "x-auth-token", "x-access-token", "api-key")


class AuthAnalyzer:
    name = "authentication"

    def __init__(self) -> None:
        self.login_endpoints: dict[str, int] = {}  # "METHOD host/path" -> sample id
        self.logout_endpoints: dict[str, int] = {}
        self.auth_endpoints: dict[str, int] = {}
        self.auth_headers: dict[str, set[str]] = defaultdict(set)  # host -> {Header (scheme)}
        self.session_cookies: dict[tuple[str, str], dict] = {}  # (host, name) -> info
        self._sample: dict[str, int] = {}

    def feed(self, txn: Transaction) -> None:
        r = txn.request
        target = f"{r.method} {r.host}{normalize_path(r.path)}"
        rid = txn.id or 0
        if _LOGOUT.search(r.path):
            self.logout_endpoints.setdefault(target, rid)
        elif _LOGIN.search(r.path) and r.method in ("POST", "PUT", "GET"):
            # GET login pages are common; only POST-like is a credential submission
            (self.login_endpoints if r.method != "GET" else self.auth_endpoints).setdefault(target, rid)
        elif _AUTH_RELATED.search(r.path):
            self.auth_endpoints.setdefault(target, rid)

        for k, v in r.headers:
            lk = k.lower()
            if lk in _AUTH_HEADERS:
                scheme = v.split(" ", 1)[0] if lk == "authorization" and " " in v else ""
                self.auth_headers[r.host].add(f"{k}{f' ({scheme})' if scheme else ''}")
                self._sample.setdefault(r.host, rid)

        if txn.response is not None:
            for k, v in txn.response.headers:
                if k.lower() != "set-cookie":
                    continue
                parsed = parse_set_cookie(v)
                if not parsed or not _SESSION_COOKIE.search(parsed[0]):
                    continue
                attrs = parsed[2].lower()
                info = self.session_cookies.setdefault((r.host, parsed[0]), {
                    "httponly": True, "secure": True, "samesite": True, "sample": rid,
                })
                info["httponly"] &= "httponly" in attrs
                info["secure"] &= "secure" in attrs
                info["samesite"] &= "samesite" in attrs

    def finish(self) -> list[Lead]:
        leads: list[Lead] = []
        for t, rid in sorted(self.login_endpoints.items()):
            leads.append(Lead("auth:login-endpoint", f"Login/credential endpoint: {t}",
                              "Check for user enumeration (different responses for unknown user vs wrong password), "
                              "rate limiting, and lockout behaviour — using only your own test accounts.", "info", rid or None))
        for t, rid in sorted(self.logout_endpoints.items()):
            leads.append(Lead("auth:logout-endpoint", f"Logout endpoint: {t}",
                              "Check that the session is actually invalidated server-side.", "info", rid or None))
        for t, rid in sorted(self.auth_endpoints.items()):
            leads.append(Lead("auth:related-endpoint", f"Authentication-related endpoint: {t}", "", "info", rid or None))
        for host, kinds in sorted(self.auth_headers.items()):
            leads.append(Lead("auth:header", f"Auth header(s) in use on {host}: {', '.join(sorted(kinds))}",
                              "Test what happens when the credential is removed, swapped for another account's, or expired.",
                              "info", self._sample.get(host) or None))
        for (host, name), info in sorted(self.session_cookies.items()):
            missing = [f for f, ok in (("HttpOnly", info["httponly"]), ("Secure", info["secure"]), ("SameSite", info["samesite"])) if not ok]
            sev = "low" if missing else "info"
            detail = f"Missing flags: {', '.join(missing)}." if missing else "HttpOnly, Secure and SameSite all set."
            leads.append(Lead("auth:session-cookie", f"Session-like cookie '{name}' on {host}", detail, sev, info["sample"] or None))
        return leads
