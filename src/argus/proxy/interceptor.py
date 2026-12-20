"""
mitmproxy addon that turns live flows into `Transaction` objects and
hands them to a sink (the storage Recorder in production, a plain list
in tests).

The addon never blocks the proxy on slow work and never lets a sink
failure break the user's browsing: sink errors are logged and dropped.
Only the exception *type* is logged: messages can embed captured data.
"""

from __future__ import annotations

import logging
from typing import Protocol
from urllib.parse import urlsplit

from argus.proxy.models import (
    CapturedRequest,
    CapturedResponse,
    Transaction,
    WebSocketMessageData,
    header_value,
)
from argus.proxy.scope import host_in_scope
from argus.proxy.websocket import message_to_data

log = logging.getLogger("argus.interceptor")


class TransactionSink(Protocol):
    def submit_transaction(self, flow_id: str, txn: Transaction) -> None: ...
    def submit_ws_message(self, flow_id: str, msg: WebSocketMessageData) -> None: ...


def _headers(msg) -> list[tuple[str, str]]:
    return [(k, v) for k, v in msg.headers.items(multi=True)]


def _body(msg) -> tuple[bytes, int, bool]:
    """Return (stored_body, true_size, truncated).

    With large-body streaming enabled mitmproxy never buffers the body,
    so `content` is None: we then only know the declared size.
    """
    content = msg.get_content(strict=False)
    declared = msg.headers.get("content-length")
    if content is None:
        size = int(declared) if declared and declared.isdigit() else 0
        return b"", size, True
    return content, len(content), False


def flow_to_transaction(flow) -> Transaction:
    req = flow.request
    split = urlsplit(req.path)
    req_body, req_size, req_trunc = _body(req)
    request = CapturedRequest(
        method=req.method,
        scheme=req.scheme,
        host=req.host,
        port=req.port,
        path=split.path or "/",
        query=split.query,
        url=req.pretty_url,
        http_version=req.http_version,
        headers=_headers(req),
        body=req_body,
        body_size=req_size,
        body_truncated=req_trunc,
        timestamp_start=req.timestamp_start or 0.0,
    )

    response = None
    duration = None
    content_type = ""
    is_ws = False
    if flow.response is not None:
        res = flow.response
        res_body, res_size, res_trunc = _body(res)
        response = CapturedResponse(
            status_code=res.status_code,
            reason=res.reason or "",
            http_version=res.http_version,
            headers=_headers(res),
            body=res_body,
            body_size=res_size,
            body_truncated=res_trunc,
            timestamp_start=res.timestamp_start or 0.0,
            timestamp_end=res.timestamp_end or 0.0,
        )
        if res.timestamp_end and req.timestamp_start:
            duration = max(0.0, (res.timestamp_end - req.timestamp_start) * 1000.0)
        content_type = header_value(response.headers, "content-type") or ""
        is_ws = res.status_code == 101 and "websocket" in (
            header_value(response.headers, "upgrade") or ""
        ).lower()

    peer = getattr(flow.client_conn, "peername", None)
    return Transaction(
        request=request,
        response=response,
        duration_ms=duration,
        content_type=content_type,
        client_ip=peer[0] if peer else None,
        error=str(flow.error) if getattr(flow, "error", None) else None,
        is_websocket=is_ws,
    )


class TraceAddon:
    def __init__(
        self,
        sink: TransactionSink,
        scope_patterns: list[str] | None = None,
        capture_scope_only: bool = False,
        inject_headers: dict[str, str] | None = None,
    ) -> None:
        self.sink = sink
        self.scope_patterns = scope_patterns or []
        self.capture_scope_only = capture_scope_only
        # Headers set on live requests to in-scope hosts only (e.g. a
        # program-mandated User-Agent). Empty = the proxy never modifies traffic.
        self.inject_headers = dict(inject_headers or {})

    def _skip(self, flow) -> bool:
        return self.capture_scope_only and not host_in_scope(
            flow.request.host, self.scope_patterns
        )

    # --- mitmproxy hooks ---

    def request(self, flow) -> None:
        # Opt-in: only in-scope hosts (an empty scope matches nothing), and
        # replaces any existing value so the recorded request shows what was sent.
        if not self.inject_headers or not host_in_scope(flow.request.host, self.scope_patterns):
            return
        for name, value in self.inject_headers.items():
            flow.request.headers[name] = value

    def response(self, flow) -> None:
        if self._skip(flow):
            return
        try:
            self.sink.submit_transaction(flow.id, flow_to_transaction(flow))
        except Exception as e:  # never break the user's browsing
            log.error("failed to record transaction (%s)", type(e).__name__)

    def error(self, flow) -> None:
        # Connection-level failure. Only record when there was no response,
        # otherwise `response` already captured this flow.
        if flow.response is not None or self._skip(flow):
            return
        try:
            self.sink.submit_transaction(flow.id, flow_to_transaction(flow))
        except Exception as e:
            log.error("failed to record failed transaction (%s)", type(e).__name__)

    def websocket_message(self, flow) -> None:
        if self._skip(flow) or not flow.websocket or not flow.websocket.messages:
            return
        try:
            self.sink.submit_ws_message(flow.id, message_to_data(flow.websocket.messages[-1]))
        except Exception as e:
            log.error("failed to record websocket message (%s)", type(e).__name__)
