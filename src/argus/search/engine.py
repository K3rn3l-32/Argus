"""
Search over persisted traffic.

SQLite does the filtering (see search/filters.py), so results come from
the whole stored history, not just what is on screen. This module adds
"where did it match" explanations for the rows that are displayed.
"""

from __future__ import annotations

from dataclasses import dataclass

from argus.analyzer.parameters import extract_parameters
from argus.analyzer.secrets import redact_text
from argus.proxy.models import Transaction
from argus.search.filters import SearchFilters
from argus.storage.repository import Repository, RequestSummary


@dataclass
class SearchHit:
    summary: RequestSummary
    matches: list[tuple[str, str]]  # (where, snippet)


def _snippet(text: str, needle: str, width: int = 50) -> str | None:
    i = text.lower().find(needle.lower())
    if i < 0:
        return None
    start, end = max(0, i - width), min(len(text), i + len(needle) + width)
    return ("…" if start else "") + text[start:end].replace("\n", " ") + ("…" if end < len(text) else "")


def explain_matches(txn: Transaction, filters: SearchFilters) -> list[tuple[str, str]]:
    """Describe which parts of `txn` matched the text-like filters. Snippets are secret-redacted."""
    out: list[tuple[str, str]] = []

    def add(where: str, hay: str, needle: str | None) -> None:
        if needle and (s := _snippet(hay, needle)):
            out.append((where, redact_text(s)))

    needles = [n for n in (filters.text, filters.header, filters.param, filters.request_body, filters.response_body, filters.url_contains) if n]
    for n in dict.fromkeys(needles):
        add("url", txn.request.url, n)
        for k, v in txn.request.headers:
            add(f"request header {k}", f"{k}: {v}", n)
        if txn.response:
            for k, v in txn.response.headers:
                add(f"response header {k}", f"{k}: {v}", n)
        for p in extract_parameters(txn):
            add(f"parameter [{p.location}]", f"{p.name}={p.value}", n)
        add("request body", txn.request.body.decode("utf-8", errors="replace"), n)
        if txn.response:
            add("response body", txn.response.body.decode("utf-8", errors="replace"), n)
    return out[:6]


class SearchEngine:
    def __init__(self, repo: Repository) -> None:
        self.repo = repo

    def search(
        self, filters: SearchFilters, project_id: int | None = None, limit: int = 50, explain: bool = True
    ) -> list[SearchHit]:
        rows = self.repo.list_summaries(filters, project_id, limit=limit)
        hits = []
        for row in rows:
            matches = []
            if explain:
                txn = self.repo.get_transaction(row.id, body_limit=200_000)
                if txn:
                    matches = explain_matches(txn, filters)
            hits.append(SearchHit(row, matches))
        return hits
