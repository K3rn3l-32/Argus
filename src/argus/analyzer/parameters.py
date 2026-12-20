"""
Parameter extraction (stored per request) and, in Phase 5, classification
of which parameters look interesting for access-control testing.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

from argus.proxy.cookies import parse_cookie_header
from argus.proxy.models import Transaction, header_value

MAX_PARAMS_PER_REQUEST = 200
MAX_VALUE_LEN = 300


@dataclass(frozen=True)
class ExtractedParam:
    location: str  # query | body | json | cookie
    name: str
    value: str


def _flatten_json(obj, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out += _flatten_json(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for item in obj[:50]:
            out += _flatten_json(item, f"{prefix}[]")
    elif prefix:
        out.append((prefix, "" if obj is None else str(obj)))
    return out


def extract_parameters(txn: Transaction) -> list[ExtractedParam]:
    req = txn.request
    params: list[ExtractedParam] = []

    for k, v in parse_qsl(req.query, keep_blank_values=True):
        params.append(ExtractedParam("query", k, v[:MAX_VALUE_LEN]))

    ctype = (header_value(req.headers, "content-type") or "").lower()
    if req.body:
        text = req.body.decode("utf-8", errors="replace")
        if "application/x-www-form-urlencoded" in ctype:
            for k, v in parse_qsl(text, keep_blank_values=True):
                params.append(ExtractedParam("body", k, v[:MAX_VALUE_LEN]))
        elif "json" in ctype or text.lstrip()[:1] in "{[":
            try:
                for k, v in _flatten_json(json.loads(text)):
                    params.append(ExtractedParam("json", k, v[:MAX_VALUE_LEN]))
            except ValueError:
                pass

    for hk, hv in req.headers:
        if hk.lower() == "cookie":
            for name, val in parse_cookie_header(hv):
                params.append(ExtractedParam("cookie", name, val[:MAX_VALUE_LEN]))

    return params[:MAX_PARAMS_PER_REQUEST]


# ------------------------------------------------- classification (Phase 5)

import re  # noqa: E402
from collections import Counter  # noqa: E402

from argus.analyzer.endpoints import normalize_path  # noqa: E402
from argus.analyzer.leads import Lead  # noqa: E402
from argus.analyzer.secrets import mask  # noqa: E402

# category -> exact (normalised) names. Matching is on the LAST path segment
# of the parameter name, snake_cased: "user.accountId" -> "account_id".
_CATEGORIES: dict[str, set[str]] = {
    "object-reference": {
        "id", "uid", "user_id", "userid", "account_id", "acct_id", "customer_id", "client_id",
        "order_id", "invoice_id", "loginid", "login_id", "profile_id", "org_id", "tenant_id",
        "group_id", "project_id", "document_id", "file_id", "transaction_id", "wallet_id",
        "session_id", "request_id", "ticket_id", "account", "user", "owner", "owner_id",
    },
    "privilege": {"role", "roles", "admin", "is_admin", "isadmin", "permission", "permissions",
                  "scope", "scopes", "privilege", "level", "group", "superuser", "is_staff"},
    "redirect": {"redirect", "redirect_uri", "redirect_url", "return", "return_to", "returnto",
                 "return_url", "next", "url", "callback", "continue", "dest", "destination", "goto"},
    "credential": {"token", "access_token", "refresh_token", "id_token", "api_key", "apikey", "key",
                   "secret", "client_secret", "password", "passwd", "pass", "otp", "code", "csrf",
                   "csrf_token", "session", "sessionid", "auth"},
    "personal-data": {"email", "phone", "mobile", "address", "dob", "ssn", "iban", "card", "name"},
}
_LOOKUP = {n: cat for cat, names in _CATEGORIES.items() for n in names}
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def canonical_name(name: str) -> str:
    last = name.split(".")[-1].replace("[]", "")
    return _CAMEL.sub("_", last).lower().replace("-", "_")


def classify_parameter(name: str) -> str | None:
    n = canonical_name(name)
    if n in _LOOKUP:
        return _LOOKUP[n]
    if n.endswith("_id") or n.endswith("_uuid"):
        return "object-reference"
    return None


_LEAD_FOR = {
    "object-reference": ("medium", "Compare with a second account: does swapping this identifier expose another user's data?"),
    "privilege": ("medium", "Check whether the server trusts this client-supplied role/permission value."),
    "redirect": ("low", "Redirect/URL parameters are open-redirect and SSRF candidates — check how the target is validated."),
    "credential": ("low", "Credential-like value sent as a parameter; check whether it travels in URLs/logs/Referer."),
    "personal-data": ("info", "Personal data parameter; check access control on the endpoint that serves it."),
}


@dataclass
class ParamInfo:
    name: str
    category: str | None
    locations: set[str] = field(default_factory=set)
    endpoints: set[str] = field(default_factory=set)
    count: int = 0
    examples: list[str] = field(default_factory=list)
    sample_id: int | None = None


class ParameterAnalyzer:
    name = "parameters"

    def __init__(self) -> None:
        self.params: dict[str, ParamInfo] = {}
        self._lead_keys: dict[tuple[str, str, str], tuple[int, str]] = {}
        self._counts: Counter = Counter()

    def feed(self, txn: Transaction) -> None:
        endpoint = f"{txn.request.method} {txn.request.host}{normalize_path(txn.request.path)}"
        for p in extract_parameters(txn):
            if p.location == "cookie":
                continue  # cookies are covered by the authentication analyzer
            cname = canonical_name(p.name)
            info = self.params.get(cname)
            if info is None:
                info = self.params[cname] = ParamInfo(cname, classify_parameter(p.name), sample_id=txn.id)
            info.locations.add(p.location)
            info.endpoints.add(endpoint)
            info.count += 1
            shown = mask(p.value) if info.category == "credential" else p.value
            if shown and shown not in info.examples and len(info.examples) < 3:
                info.examples.append(shown[:60])
            if info.category:
                self._counts[(cname, endpoint, p.location)] += 1
                self._lead_keys.setdefault((cname, endpoint, p.location), (txn.id or 0, info.category))

    def interesting(self, category: str | None = None) -> list[ParamInfo]:
        rows = [p for p in self.params.values() if p.category and (not category or p.category == category)]
        return sorted(rows, key=lambda p: (p.category or "", -p.count, p.name))

    def finish(self) -> list[Lead]:
        leads: list[Lead] = []
        for (cname, endpoint, loc), (rid, cat) in sorted(self._lead_keys.items()):
            sev, advice = _LEAD_FOR[cat]
            # a credential in the URL query string is a stronger lead than one in a body
            if cat == "credential" and loc == "query":
                sev, advice = "medium", "A credential-like value is sent in the URL query string, where it can leak via logs, history and Referer."
            leads.append(Lead(
                f"parameter:{cat}", f"'{cname}' ({loc}) on {endpoint}",
                f"Seen {self._counts[(cname, endpoint, loc)]}x. {advice}", sev, rid or None,
            ))
        return leads
