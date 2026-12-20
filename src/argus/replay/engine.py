"""
Replay engine: the only component that actively sends traffic.

Safety rules enforced HERE (not just in the CLI), so no caller can bypass
them by accident:

  1. Scope      - the target host must match `in_scope_hosts`; an empty
                  scope blocks everything.
  2. Consent    - `confirmed=True` must be passed explicitly.
  3. Rate limit - at most `replay_rate_limit_per_minute` replays per
                  minute, counted persistently across processes.
  4. Redirects  - never followed automatically; followed manually only
                  while every hop stays in scope, otherwise the redirect
                  response is returned and the target is reported blocked.
                  Credentials are not forwarded to a different host.
  5. Isolation  - results are stored in `replay_records`, never mixed
                  into the original captured traffic.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import requests

from argus.config import Settings
from argus.proxy.models import Transaction
from argus.proxy.scope import require_in_scope, url_in_scope
from argus.replay.diff import ResponseView
from argus.replay.editor import HOP_BY_HOP, ReplaySpec
from argus.storage.models import ReplayRecord
from argus.storage.repository import Repository

REDIRECT_CODES = {301, 302, 303, 307, 308}
CROSS_HOST_STRIP = {"authorization", "cookie", "proxy-authorization"}


class ReplayError(Exception):
    pass


class ConfirmationRequired(ReplayError):
    pass


class RateLimitExceeded(ReplayError):
    def __init__(self, limit: int, retry_after: float) -> None:
        super().__init__(f"replay rate limit reached ({limit}/minute); retry in {retry_after:.0f}s")
        self.retry_after = retry_after


@dataclass
class ReplayResult:
    record_id: int | None
    spec: ReplaySpec
    status_code: int | None = None
    reason: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    duration_ms: float | None = None
    error: str | None = None
    hops: list[tuple[int, str]] = field(default_factory=list)  # (status, target) followed or blocked
    redirect_blocked: str | None = None
    truncated: bool = False

    def view(self) -> ResponseView:
        ctype = next((v for k, v in self.headers if k.lower() == "content-type"), "")
        return ResponseView(self.status_code, self.headers, self.body, ctype)


def view_from_transaction(txn: Transaction) -> ResponseView:
    r = txn.response
    if r is None:
        return ResponseView(None, [], b"", "")
    return ResponseView(r.status_code, r.headers, r.body, txn.content_type, r.body_size)


def view_from_record(rec: ReplayRecord) -> ResponseView:
    headers = [tuple(h) for h in json.loads(rec.response_headers or "[]")]
    ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
    return ResponseView(rec.status_code, headers, rec.response_body or b"", ctype)


class ReplayEngine:
    def __init__(self, repo: Repository, cfg: Settings, session: requests.Session | None = None) -> None:
        self.repo = repo
        self.cfg = cfg
        self.session = session or requests.Session()
        self.session.trust_env = False  # never route replays through env proxies (incl. ourselves)

    # ---------------------------------------------------------- building

    @staticmethod
    def spec_from_transaction(txn: Transaction) -> ReplaySpec:
        if txn.is_websocket:
            raise ReplayError("WebSocket handshakes cannot be replayed.")
        r = txn.request
        if r.body_truncated and not r.body and r.body_size:
            raise ReplayError("The original request body was not stored (too large), so it cannot be replayed faithfully.")
        headers = [(k, v) for k, v in r.headers if k.lower() not in HOP_BY_HOP]
        return ReplaySpec(r.method, r.url, headers, r.body)

    def with_default_headers(self, spec: ReplaySpec) -> tuple[ReplaySpec, list[str]]:
        """Add configured `replay_extra_headers` the request does not already carry."""
        have = {k.lower() for k, _ in spec.headers}
        added = [(k, v) for k, v in self.cfg.replay_extra_headers.items() if k.lower() not in have]
        if not added:
            return spec, []
        return (ReplaySpec(spec.method, spec.url, list(spec.headers) + added, spec.body),
                [f"added configured header {k}" for k, _ in added])

    # ------------------------------------------------------------ safety

    def check(self, spec: ReplaySpec) -> None:
        """Validate scheme and scope. Raises ScopeViolation / ReplayError."""
        if urlsplit(spec.url).scheme not in ("http", "https"):
            raise ReplayError(f"only http/https URLs can be replayed (got {spec.url!r})")
        require_in_scope(spec.url, self.cfg.in_scope_hosts)

    def _enforce_rate_limit(self) -> None:
        limit = self.cfg.replay_rate_limit_per_minute
        now = time.time()
        recent = self.repo.replay_times_since(now - 60)
        if len(recent) >= limit:
            raise RateLimitExceeded(limit, max(1.0, recent[0] + 60 - now))

    # ----------------------------------------------------------- sending

    @staticmethod
    def _header_dict(headers: list[tuple[str, str]]) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in headers:
            out[k] = f"{out[k]}; {v}" if k in out and k.lower() == "cookie" else (f"{out[k]}, {v}" if k in out else v)
        return out

    def _once(self, spec: ReplaySpec):
        resp = self.session.request(
            spec.method, spec.url, headers=self._header_dict(spec.headers), data=spec.body or None,
            allow_redirects=False, timeout=self.cfg.replay_timeout_seconds,
            verify=self.cfg.replay_verify_tls, stream=True,
        )
        cap = self.cfg.replay_max_response_bytes
        chunks, total, truncated = [], 0, False
        for chunk in resp.iter_content(65536):
            total += len(chunk)
            if total > cap:
                chunks.append(chunk[: len(chunk) - (total - cap)])
                truncated = True
                break
            chunks.append(chunk)
        resp.close()
        raw = resp.raw.headers
        headers = [(k, v) for k in raw for v in raw.getlist(k)]
        return resp.status_code, resp.reason or "", headers, b"".join(chunks), truncated

    @staticmethod
    def _follow_spec(spec: ReplaySpec, status: int, target: str) -> ReplaySpec:
        method, body, headers = spec.method, spec.body, list(spec.headers)
        if status == 303 or (status in (301, 302) and method not in ("GET", "HEAD")):
            method, body = "GET", b""
            headers = [(k, v) for k, v in headers if k.lower() not in ("content-type", "content-length")]
        if urlsplit(target).netloc.lower() != urlsplit(spec.url).netloc.lower():
            headers = [(k, v) for k, v in headers if k.lower() not in CROSS_HOST_STRIP]
        return ReplaySpec(method, target, headers, body)

    def send(
        self,
        spec: ReplaySpec,
        *,
        confirmed: bool = False,
        original_request_id: int | None = None,
        project_id: int | None = None,
        edits: list[str] | None = None,
    ) -> ReplayResult:
        if not confirmed:
            raise ConfirmationRequired("sending a request requires explicit confirmation (confirmed=True)")
        spec, added = self.with_default_headers(spec)  # idempotent: a no-op if the CLI already added them
        edits = list(edits or []) + added
        self.check(spec)  # may raise ScopeViolation; blocked attempts are not counted against the limit
        self._enforce_rate_limit()

        result = ReplayResult(record_id=None, spec=spec)
        started = time.time()
        current = spec
        try:
            for hop in range(self.cfg.replay_max_redirects + 1):
                status, reason, headers, body, truncated = self._once(current)
                result.status_code, result.reason, result.headers = status, reason, headers
                result.body, result.truncated = body, truncated
                location = next((v for k, v in headers if k.lower() == "location"), None)
                if status not in REDIRECT_CODES or not location:
                    break
                target = urljoin(current.url, location)
                result.hops.append((status, target))
                if not url_in_scope(target, self.cfg.in_scope_hosts):
                    result.redirect_blocked = target  # stop; the 3xx itself is the result
                    break
                if hop == self.cfg.replay_max_redirects:
                    result.error = f"stopped after {self.cfg.replay_max_redirects} redirects"
                    break
                current = self._follow_spec(current, status, target)
        except requests.RequestException as e:
            result.error = f"{type(e).__name__}: {e}"
        result.duration_ms = (time.time() - started) * 1000.0

        notes = list(edits or [])
        for status, target in result.hops:
            notes.append(f"redirect {status} -> {target}")
        if result.redirect_blocked:
            notes.append("redirect target is out of scope: NOT followed")
        pid = project_id or (self.repo.request_project_id(original_request_id) if original_request_id else None) \
            or self.repo.active_project_id()
        result.record_id = self.repo.save_replay(
            pid, original_request_id, spec.method, spec.url, spec.headers, spec.body,
            result.status_code, result.headers, result.body, result.duration_ms, result.error, "; ".join(notes),
        )
        return result
