"""Build displayable text for a captured request."""

from __future__ import annotations

from argus.analyzer.parameters import extract_parameters
from argus.analyzer.secrets import redact_headers
from argus.proxy.cookies import parse_cookie_header
from argus.proxy.models import Transaction, header_value
from argus.terminal.widgets import format_body, human_size


def _headers(txn: Transaction, reveal: bool):
    h = txn.request.headers
    return h if reveal else redact_headers(h)


def request_target(txn: Transaction) -> str:
    r = txn.request
    return r.path + (f"?{r.query}" if r.query else "")


def raw_request(txn: Transaction, reveal: bool = False) -> str:
    r = txn.request
    lines = [f"{r.method} {request_target(txn)} {r.http_version}"]
    lines += [f"{k}: {v}" for k, v in _headers(txn, reveal)]
    lines.append("")
    lines.append(format_body(r.body, header_value(r.headers, "content-type") or "", r.body_size, r.body_truncated, redact=not reveal))
    return "\n".join(lines)


def headers_text(txn: Transaction, reveal: bool = False) -> str:
    return "\n".join(f"{k}: {v}" for k, v in _headers(txn, reveal)) or "<no headers>"


def cookies_text(txn: Transaction, reveal: bool = False) -> str:
    from argus.analyzer.secrets import mask
    rows = []
    for k, v in txn.request.headers:
        if k.lower() == "cookie":
            rows += [(n, val) for n, val in parse_cookie_header(v)]
    if not rows:
        return "<no cookies sent>"
    return "\n".join(f"{n} = {val if reveal else mask(val)}" for n, val in rows)


def params_text(txn: Transaction) -> str:
    params = [p for p in extract_parameters(txn) if p.location != "cookie"]
    if not params:
        return "<no parameters>"
    return "\n".join(f"[{p.location}] {p.name} = {p.value}" for p in params)


def body_text(txn: Transaction, reveal: bool = False) -> str:
    r = txn.request
    return format_body(r.body, header_value(r.headers, "content-type") or "", r.body_size, r.body_truncated, redact=not reveal)


def summary_line(txn: Transaction) -> str:
    r = txn.request
    return f"#{txn.id}  {r.method} {r.url}  ({human_size(r.body_size)} request body)"


# ------------------------------------------------------------ Textual pane

from textual.app import ComposeResult  # noqa: E402
from textual.containers import Vertical  # noqa: E402
from textual.widgets import Label, TabbedContent, TabPane, TextArea  # noqa: E402

_REQ_TABS = (("raw", "Raw"), ("headers", "Headers"), ("cookies", "Cookies"), ("params", "Params"), ("body", "Body"))


class RequestPane(Vertical):
    """REQUEST INSPECTOR: raw HTTP, headers, cookies, query/body params, body."""

    def compose(self) -> ComposeResult:
        yield Label("REQUEST", classes="pane-title")
        with TabbedContent(id="req-tabs"):
            for key, title in _REQ_TABS:
                with TabPane(title, id=f"req-{key}-pane"):
                    yield TextArea("", read_only=True, show_line_numbers=False, id=f"req-{key}")

    def show(self, txn: Transaction | None, reveal: bool = False) -> None:
        if txn is None:
            texts = {k: "No request selected." for k, _ in _REQ_TABS}
        else:
            texts = {
                "raw": raw_request(txn, reveal), "headers": headers_text(txn, reveal),
                "cookies": cookies_text(txn, reveal), "params": params_text(txn),
                "body": body_text(txn, reveal),
            }
        for key, text in texts.items():
            self.query_one(f"#req-{key}", TextArea).load_text(text)
