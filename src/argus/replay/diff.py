"""Response comparison: status, headers, body, length and JSON structure."""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass, field

from argus.analyzer.secrets import redact_header_value, redact_text

# Headers that differ on essentially every request; reported collapsed.
VOLATILE_HEADERS = frozenset({
    "date", "age", "cf-ray", "x-request-id", "x-correlation-id", "x-trace-id", "x-amzn-requestid",
    "x-amz-cf-id", "server-timing", "report-to", "nel", "set-cookie", "expires", "last-modified",
    "etag", "content-length", "x-envoy-upstream-service-time",
})
MAX_BODY_DIFF_LINES = 80


@dataclass
class ResponseView:
    """A response normalised from either captured traffic or a replay."""

    status_code: int | None
    headers: list[tuple[str, str]]
    body: bytes
    content_type: str = ""
    body_size: int | None = None  # true size if the body was not fully stored

    @property
    def size(self) -> int:
        return self.body_size if self.body_size is not None else len(self.body)


@dataclass
class JsonDiff:
    added_paths: list[str] = field(default_factory=list)
    removed_paths: list[str] = field(default_factory=list)
    type_changes: list[tuple[str, str, str]] = field(default_factory=list)
    value_changes: list[tuple[str, str, str]] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not (self.added_paths or self.removed_paths or self.type_changes or self.value_changes)

    @property
    def structure_changed(self) -> bool:
        return bool(self.added_paths or self.removed_paths or self.type_changes)


@dataclass
class DiffResult:
    status: tuple[int | None, int | None] | None = None  # set only if different
    headers_added: list[tuple[str, str]] = field(default_factory=list)
    headers_removed: list[tuple[str, str]] = field(default_factory=list)
    headers_changed: list[tuple[str, str, str]] = field(default_factory=list)
    volatile_changed: list[str] = field(default_factory=list)
    length: tuple[int, int] | None = None  # set only if different
    body_changed: bool = False
    body_diff: list[str] = field(default_factory=list)
    json: JsonDiff | None = None

    @property
    def identical(self) -> bool:
        return not (self.status or self.headers_added or self.headers_removed or self.headers_changed
                    or self.length or self.body_changed)


# ----------------------------------------------------------------- JSON

def _flatten(obj, prefix: str = "") -> dict[str, tuple[str, object]]:
    """path -> (type name, scalar value or None for containers)."""
    out: dict[str, tuple[str, object]] = {}
    if isinstance(obj, dict):
        out[prefix or "$"] = ("object", None)
        for k, v in obj.items():
            out.update(_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        out[prefix or "$"] = ("array", None)
        for i, item in enumerate(obj[:200]):
            out.update(_flatten(item, f"{prefix}[{i}]"))
    else:
        t = "null" if obj is None else type(obj).__name__
        out[prefix or "$"] = (t, obj)
    return out


def _parse_json(body: bytes):
    try:
        return True, json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False, None


def diff_json(a: bytes, b: bytes) -> JsonDiff | None:
    ok_a, ja = _parse_json(a)
    ok_b, jb = _parse_json(b)
    if not (ok_a and ok_b):
        return None
    fa, fb = _flatten(ja), _flatten(jb)
    d = JsonDiff()
    d.added_paths = sorted(set(fb) - set(fa))
    d.removed_paths = sorted(set(fa) - set(fb))
    for path in sorted(set(fa) & set(fb)):
        ta, va = fa[path]
        tb, vb = fb[path]
        if ta != tb:
            d.type_changes.append((path, ta, tb))
        elif va != vb:
            d.value_changes.append((path, str(va)[:80], str(vb)[:80]))
    return d


# -------------------------------------------------------------- main diff

def diff_responses(a: ResponseView, b: ResponseView) -> DiffResult:
    r = DiffResult()
    if a.status_code != b.status_code:
        r.status = (a.status_code, b.status_code)

    ha: dict[str, list[str]] = {}
    hb: dict[str, list[str]] = {}
    for k, v in a.headers:
        ha.setdefault(k.lower(), []).append(v)
    for k, v in b.headers:
        hb.setdefault(k.lower(), []).append(v)
    for name in sorted(set(ha) | set(hb)):
        va, vb = ha.get(name), hb.get(name)
        if va == vb:
            continue
        if name in VOLATILE_HEADERS:
            r.volatile_changed.append(name)
        elif va is None:
            r.headers_added += [(name, x) for x in vb]
        elif vb is None:
            r.headers_removed += [(name, x) for x in va]
        else:
            r.headers_changed.append((name, "; ".join(va), "; ".join(vb)))

    if a.size != b.size:
        r.length = (a.size, b.size)

    if a.body != b.body:
        r.body_changed = True
        r.json = diff_json(a.body, b.body)
        ta = a.body.decode("utf-8", errors="replace").splitlines()
        tb = b.body.decode("utf-8", errors="replace").splitlines()
        if r.json is not None:  # compare pretty-printed so a one-line JSON diffs usefully
            ta = json.dumps(json.loads(a.body), indent=2, sort_keys=True).splitlines()
            tb = json.dumps(json.loads(b.body), indent=2, sort_keys=True).splitlines()
        r.body_diff = list(difflib.unified_diff(ta, tb, "original", "other", lineterm="", n=2))
    return r


def format_diff(r: DiffResult, reveal: bool = False) -> str:
    """Human-readable report. Header values and body lines are secret-redacted unless `reveal`."""
    if r.identical and not r.volatile_changed:
        return "Responses are identical (status, headers, body)."
    out: list[str] = []
    out.append(f"Status:  {r.status[0]} -> {r.status[1]}" if r.status else "Status:  same")
    out.append(f"Length:  {r.length[0]} -> {r.length[1]} bytes" if r.length else "Length:  same")
    out.append("Body:    " + ("DIFFERENT" if r.body_changed else "same"))

    sh = (lambda n, v: v) if reveal else redact_header_value
    if r.headers_added or r.headers_removed or r.headers_changed:
        out.append("\nHeaders:")
        out += [f"  + {n}: {sh(n, v)}" for n, v in r.headers_added]
        out += [f"  - {n}: {sh(n, v)}" for n, v in r.headers_removed]
        out += [f"  ~ {n}: {sh(n, a)}  ->  {sh(n, b)}" for n, a, b in r.headers_changed]
    if r.volatile_changed:
        out.append(f"  ({len(r.volatile_changed)} volatile header(s) differ, as expected: {', '.join(r.volatile_changed)})")

    if r.json is not None and not r.json.is_empty():
        j = r.json
        out.append("\nJSON structure:")
        out += [f"  + {p}" for p in j.added_paths[:25]]
        out += [f"  - {p}" for p in j.removed_paths[:25]]
        out += [f"  type {p}: {a} -> {b}" for p, a, b in j.type_changes[:25]]
        if j.value_changes:
            out.append("JSON values changed (same structure):")
            show = (lambda s: s) if reveal else redact_text
            out += [f"  {p}: {show(a)!r} -> {show(b)!r}" for p, a, b in j.value_changes[:25]]
        hidden = sum(max(0, len(x) - 25) for x in (j.added_paths, j.removed_paths, j.type_changes, j.value_changes))
        if hidden:
            out.append(f"  … and {hidden} more")
    elif r.json is not None:
        out.append("\nJSON: identical structure and values")

    if r.body_diff:
        out.append("\nBody diff:")
        lines = r.body_diff[:MAX_BODY_DIFF_LINES]
        out += [("  " + l) if reveal else "  " + redact_text(l) for l in lines]
        if len(r.body_diff) > MAX_BODY_DIFF_LINES:
            out.append(f"  … {len(r.body_diff) - MAX_BODY_DIFF_LINES} more diff lines")
    return "\n".join(out)
