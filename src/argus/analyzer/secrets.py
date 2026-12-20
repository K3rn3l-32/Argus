"""
Redaction (and, in Phase 5, secret detection).

Everything the UI/CLI prints goes through here by default: captured
traffic is stored unredacted so it can be replayed faithfully, but it is
masked on display unless the user explicitly asks to reveal it.
"""

from __future__ import annotations

from argus.proxy.cookies import parse_cookie_header

SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-access-token", "x-csrf-token",
    "x-xsrf-token", "x-session-id", "api-key",
})

REDACTED = "[REDACTED]"


def mask(value: str, keep: int = 3) -> str:
    """Mask a secret, keeping a short prefix so values stay distinguishable."""
    if len(value) <= keep * 2 + 2:
        return REDACTED
    return f"{value[:keep]}…{REDACTED}({len(value)} chars)"


def redact_cookie_header(value: str) -> str:
    pairs = parse_cookie_header(value)
    if not pairs:
        return REDACTED
    return "; ".join(f"{n}={mask(v)}" for n, v in pairs)


def redact_set_cookie(value: str) -> str:
    first, sep, attrs = value.partition(";")
    name, eq, val = first.partition("=")
    return f"{name}{eq}{mask(val)}{sep}{attrs}"


def redact_header_value(name: str, value: str) -> str:
    n = name.lower()
    if n == "cookie":
        return redact_cookie_header(value)
    if n == "set-cookie":
        return redact_set_cookie(value)
    if n in ("authorization", "proxy-authorization"):
        scheme, _, token = value.partition(" ")
        return f"{scheme} {mask(token)}" if token else REDACTED
    if n in SENSITIVE_HEADERS:
        return mask(value)
    return value


def redact_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(k, redact_header_value(k, v)) for k, v in headers]


# ------------------------------------------------------- secret detection

import re  # noqa: E402
from dataclasses import dataclass  # noqa: E402


@dataclass(frozen=True)
class SecretMatch:
    kind: str
    masked: str  # NEVER the raw value — safe to print and store


_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe secret key", re.compile(r"\b[sr]k_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("Bearer token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{20,})")),
    ("Basic auth credentials", re.compile(r"(?i)\bbasic\s+([A-Za-z0-9+/=]{12,})")),
    ("Secret-looking assignment", re.compile(
        r"""(?ix)["']?\b(api[_-]?key|secret|passwd|password|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\b["']?
            \s*[:=]\s*["']([^"'\s]{8,})["']""")),
]

PLACEHOLDER_HINTS = ("example", "your_", "your-", "xxxx", "changeme", "placeholder", "<", "{{", "****")


def _is_placeholder(value: str) -> bool:
    v = value.lower()
    return any(h in v for h in PLACEHOLDER_HINTS) or len(set(v)) <= 3


def find_secrets(text: str) -> list[SecretMatch]:
    """Return possible secrets in `text` as masked matches (deduplicated)."""
    found: dict[tuple[str, str], SecretMatch] = {}
    for kind, pat in _PATTERNS:
        for m_ in pat.finditer(text):
            value = m_.group(m_.lastindex) if m_.lastindex else m_.group(0)
            if _is_placeholder(value):
                continue
            found.setdefault((kind, value), SecretMatch(kind, mask(value)))
    return list(found.values())


def redact_text(text: str) -> str:
    """Mask every detected secret inside free text (for logs / reports)."""
    for kind, pat in _PATTERNS:
        def repl(m_: re.Match, _pat=pat) -> str:
            value = m_.group(m_.lastindex) if m_.lastindex else m_.group(0)
            return m_.group(0).replace(value, mask(value)) if not _is_placeholder(value) else m_.group(0)
        text = pat.sub(repl, text)
    return text


# ------------------------------------------------------------ analyzer

from argus.analyzer.endpoints import normalize_path  # noqa: E402
from argus.analyzer.leads import Lead  # noqa: E402
from argus.proxy.models import Transaction, header_value, is_texty  # noqa: E402

_HIGH = {"AWS access key ID", "Stripe secret key", "GitHub token", "Private key block", "Slack token"}
SCAN_LIMIT = 200_000


class SecretAnalyzer:
    """Finds possible credentials in URLs, bodies and response headers.

    Findings only ever contain *masked* previews. The user's own Cookie /
    Authorization request headers are deliberately not scanned: they are
    expected to contain credentials.
    """

    name = "secrets"

    def __init__(self) -> None:
        # (kind, location, host) -> [count, sample request id, masked preview, example endpoint]
        self._hits: dict[tuple[str, str, str], list] = {}

    def _scan(self, text: str, location: str, txn: Transaction) -> None:
        for s in find_secrets(text[:SCAN_LIMIT]):
            slot = self._hits.setdefault(
                (s.kind, location, txn.request.host),
                [0, txn.id, s.masked, f"{txn.request.method} {normalize_path(txn.request.path)}"],
            )
            slot[0] += 1

    def feed(self, txn: Transaction) -> None:
        r = txn.request
        self._scan(r.path + "?" + r.query if r.query else r.path, "URL", txn)
        if r.body and is_texty(header_value(r.headers, "content-type") or "text"):
            self._scan(r.body.decode("utf-8", errors="replace"), "request body", txn)
        if txn.response is not None:
            for k, v in txn.response.headers:
                if k.lower() not in ("set-cookie", "authorization"):
                    self._scan(v, "response header", txn)
            if txn.response.body and is_texty(txn.content_type):
                self._scan(txn.response.body.decode("utf-8", errors="replace"), "response body", txn)

    def finish(self) -> list[Lead]:
        leads = []
        for (kind, location, host), (count, rid, masked, endpoint) in sorted(self._hits.items()):
            if kind in _HIGH:
                sev = "high"
            elif location == "URL":
                sev = "medium"
            elif location == "response body":
                sev = "medium"
            else:
                sev = "low"
            leads.append(Lead(
                f"secret:{kind}", f"Possible {kind} in {location} on {host}",
                f"{count} occurrence(s), e.g. {masked} at {endpoint}. Confirm it is real and sensitive, not a public/placeholder key.",
                sev, rid,
            ))
        return leads
