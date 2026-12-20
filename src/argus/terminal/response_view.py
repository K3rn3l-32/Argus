"""Build displayable text for a captured response."""

from __future__ import annotations

from argus.analyzer.secrets import redact_headers
from argus.proxy.models import Transaction
from argus.terminal.widgets import format_body, human_duration, human_size


def status_line(txn: Transaction) -> str:
    if txn.response is None:
        return f"NO RESPONSE — {txn.error or 'unknown error'}"
    r = txn.response
    return f"{r.http_version} {r.status_code} {r.reason}".strip()


def raw_response(txn: Transaction, reveal: bool = False) -> str:
    if txn.response is None:
        return status_line(txn)
    r = txn.response
    headers = r.headers if reveal else redact_headers(r.headers)
    lines = [status_line(txn)]
    lines += [f"{k}: {v}" for k, v in headers]
    lines.append("")
    lines.append(format_body(r.body, txn.content_type, r.body_size, r.body_truncated, redact=not reveal))
    return "\n".join(lines)


def timing_text(txn: Transaction) -> str:
    size = human_size(txn.response.body_size) if txn.response else "-"
    return f"time: {human_duration(txn.duration_ms)}   size: {size}   type: {txn.content_type or '-'}"


# ------------------------------------------------------------ Textual pane

from textual.app import ComposeResult  # noqa: E402
from textual.containers import Vertical  # noqa: E402
from textual.widgets import Label, TabbedContent, TabPane, TextArea  # noqa: E402

_RES_TABS = (("raw", "Raw"), ("headers", "Headers"), ("body", "Body"), ("timing", "Timing"))


class ResponsePane(Vertical):
    """RESPONSE INSPECTOR: status, headers, pretty body, timing and size."""

    def compose(self) -> ComposeResult:
        yield Label("RESPONSE", classes="pane-title")
        with TabbedContent(id="res-tabs"):
            for key, title in _RES_TABS:
                with TabPane(title, id=f"res-{key}-pane"):
                    yield TextArea("", read_only=True, show_line_numbers=False, id=f"res-{key}")

    def show(self, txn: Transaction | None, reveal: bool = False) -> None:
        if txn is None:
            texts = {k: "No request selected." for k, _ in _RES_TABS}
        elif txn.response is None:
            msg = status_line(txn)
            texts = {"raw": msg, "headers": msg, "body": msg, "timing": timing_text(txn)}
        else:
            r = txn.response
            headers = r.headers if reveal else redact_headers(r.headers)
            texts = {
                "raw": raw_response(txn, reveal),
                "headers": "\n".join(f"{k}: {v}" for k, v in headers) or "<no headers>",
                "body": format_body(r.body, txn.content_type, r.body_size, r.body_truncated, redact=not reveal),
                "timing": f"{status_line(txn)}\n{timing_text(txn)}",
            }
        for key, text in texts.items():
            self.query_one(f"#res-{key}", TextArea).load_text(text)
