"""
Request editing for the replay engine.

All edits are pure functions of a ReplaySpec, so they are easy to test
and nothing is sent until the caller explicitly confirms.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from argus.proxy.cookies import parse_cookie_header

# Headers that describe a particular connection/body encoding and must be
# recomputed rather than replayed verbatim.
HOP_BY_HOP = {"host", "content-length", "connection", "proxy-connection", "transfer-encoding",
              "accept-encoding", "keep-alive", "upgrade", "te", "trailer", "expect"}


class EditError(ValueError):
    """An edit could not be applied (bad JSON path, malformed header, ...)."""


@dataclass
class ReplaySpec:
    method: str
    url: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""


@dataclass
class Edits:
    method: str | None = None
    set_headers: list[tuple[str, str]] = field(default_factory=list)
    remove_headers: list[str] = field(default_factory=list)
    set_cookies: list[tuple[str, str]] = field(default_factory=list)
    remove_cookies: list[str] = field(default_factory=list)
    set_query: list[tuple[str, str]] = field(default_factory=list)
    remove_query: list[str] = field(default_factory=list)
    json_set: list[tuple[str, str]] = field(default_factory=list)
    form_set: list[tuple[str, str]] = field(default_factory=list)
    body: bytes | None = None

    def is_empty(self) -> bool:
        return not any([self.method, self.set_headers, self.remove_headers, self.set_cookies, self.remove_cookies,
                        self.set_query, self.remove_query, self.json_set, self.form_set, self.body is not None])


# ------------------------------------------------------------ parsing helpers

def parse_header(text: str) -> tuple[str, str]:
    name, sep, value = text.partition(":")
    if not sep or not name.strip():
        raise EditError(f"invalid header {text!r}; use 'Name: value'")
    return name.strip(), value.strip()


def parse_kv(text: str) -> tuple[str, str]:
    key, sep, value = text.partition("=")
    if not sep or not key.strip():
        raise EditError(f"invalid assignment {text!r}; use 'name=value'")
    return key.strip(), value


def _json_value(raw: str):
    try:
        return json.loads(raw)
    except ValueError:
        return raw  # plain string


# ------------------------------------------------------------------- edits

def _replace_header(headers, name, value):
    lname = name.lower()
    out, done = [], False
    for k, v in headers:
        if k.lower() == lname:
            if not done:
                out.append((k, value))
                done = True
        else:
            out.append((k, v))
    if not done:
        out.append((name, value))
    return out


def _edit_cookies(headers, sets, removes):
    pairs: dict[str, str] = {}
    for k, v in headers:
        if k.lower() == "cookie":
            pairs.update(parse_cookie_header(v))
    for name in removes:
        pairs.pop(name, None)
    for name, value in sets:
        pairs[name] = value
    rest = [(k, v) for k, v in headers if k.lower() != "cookie"]
    if pairs:
        rest.append(("Cookie", "; ".join(f"{k}={v}" for k, v in pairs.items())))
    return rest


def _edit_query(url, sets, removes):
    parts = urlsplit(url)
    items = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in removes]
    for key, value in sets:
        for i, (k, _) in enumerate(items):
            if k == key:
                items[i] = (key, value)
                break
        else:
            items.append((key, value))
    return urlunsplit(parts._replace(query=urlencode(items)))


def _json_set(obj, path: str, value):
    keys = path.split(".")
    cur = obj
    for i, key in enumerate(keys):
        last = i == len(keys) - 1
        if isinstance(cur, list):
            try:
                idx = int(key)
            except ValueError:
                raise EditError(f"JSON path segment {key!r} must be a list index")
            if not -len(cur) <= idx < len(cur):
                raise EditError(f"JSON list index {idx} out of range in path {path!r}")
            if last:
                cur[idx] = value
            else:
                cur = cur[idx]
        elif isinstance(cur, dict):
            if last:
                cur[key] = value
            else:
                if key not in cur:
                    cur[key] = {}
                elif not isinstance(cur[key], (dict, list)):
                    raise EditError(f"cannot descend into {key!r}: it is a scalar value in path {path!r}")
                cur = cur[key]
        else:
            raise EditError(f"cannot descend into a scalar at {key!r} in path {path!r}")


def apply_edits(spec: ReplaySpec, edits: Edits) -> tuple[ReplaySpec, list[str]]:
    """Return (edited copy, human-readable summary). The input is not modified."""
    headers = list(spec.headers)
    url, method, body = spec.url, spec.method, spec.body
    summary: list[str] = []

    if edits.method and edits.method.upper() != method:
        summary.append(f"method {method} -> {edits.method.upper()}")
        method = edits.method.upper()
        if method in ("GET", "HEAD") and body:
            body = b""
            summary.append("dropped request body (GET/HEAD)")

    for name in edits.remove_headers:
        before = len(headers)
        headers = [(k, v) for k, v in headers if k.lower() != name.lower()]
        summary.append(f"removed header {name}" if len(headers) != before else f"header {name} was not present")
    for name, value in edits.set_headers:
        headers = _replace_header(headers, name, value)
        summary.append(f"set header {name}")

    if edits.set_cookies or edits.remove_cookies:
        headers = _edit_cookies(headers, edits.set_cookies, edits.remove_cookies)
        summary += [f"set cookie {n}" for n, _ in edits.set_cookies] + [f"removed cookie {n}" for n in edits.remove_cookies]

    if edits.set_query or edits.remove_query:
        url = _edit_query(url, edits.set_query, set(edits.remove_query))
        summary += [f"set query {k}" for k, _ in edits.set_query] + [f"removed query {k}" for k in edits.remove_query]

    if edits.body is not None:
        body = edits.body
        summary.append(f"replaced body ({len(body)} bytes)")

    if edits.json_set:
        try:
            doc = json.loads(body.decode("utf-8")) if body else {}
        except (ValueError, UnicodeDecodeError):
            raise EditError("--json edits need a JSON request body, but the body is not valid JSON")
        for path, raw in edits.json_set:
            _json_set(doc, path, _json_value(raw))
            summary.append(f"set JSON {path}")
        body = json.dumps(doc, separators=(",", ":")).encode()
        if not any(k.lower() == "content-type" for k, _ in headers):
            headers.append(("Content-Type", "application/json"))

    if edits.form_set:
        items = parse_qsl(body.decode("utf-8", errors="replace"), keep_blank_values=True) if body else []
        for key, value in edits.form_set:
            for i, (k, _) in enumerate(items):
                if k == key:
                    items[i] = (key, value)
                    break
            else:
                items.append((key, value))
            summary.append(f"set form field {key}")
        body = urlencode(items).encode()
        if not any(k.lower() == "content-type" for k, _ in headers):
            headers.append(("Content-Type", "application/x-www-form-urlencoded"))

    return ReplaySpec(method, url, headers, body), summary


# --------------------------------------------------- full-request editing

def to_editable_json(spec: ReplaySpec) -> str:
    """The representation shown in $EDITOR for free-form editing."""
    doc: dict = {
        "method": spec.method,
        "url": spec.url,
        "headers": [f"{k}: {v}" for k, v in spec.headers],
    }
    try:
        doc["body"] = spec.body.decode("utf-8")
    except UnicodeDecodeError:
        doc["body_base64"] = base64.b64encode(spec.body).decode()
    return json.dumps(doc, indent=2, ensure_ascii=False)


def from_editable_json(text: str) -> ReplaySpec:
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise EditError(f"edited request is not valid JSON: {e}")
    try:
        method, url = str(doc["method"]).upper(), str(doc["url"])
    except KeyError as e:
        raise EditError(f"edited request is missing {e}")
    headers = [parse_header(h) for h in doc.get("headers", [])]
    if "body_base64" in doc:
        body = base64.b64decode(doc["body_base64"])
    else:
        body = str(doc.get("body", "")).encode("utf-8")
    return ReplaySpec(method, url, headers, body)


def describe_changes(before: ReplaySpec, after: ReplaySpec) -> list[str]:
    """Summarise differences between two specs (used after free-form editing)."""
    out = []
    if before.method != after.method:
        out.append(f"method {before.method} -> {after.method}")
    if before.url != after.url:
        out.append("url changed")
    if sorted(before.headers) != sorted(after.headers):
        out.append("headers changed")
    if before.body != after.body:
        out.append("body changed")
    return out
