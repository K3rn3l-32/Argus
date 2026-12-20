"""The common result type for every analyzer.

A Lead is a *potential investigation lead*, never a confirmed
vulnerability. `severity` expresses how much the lead is worth a human's
time (info < low < medium < high), not how bad a bug would be.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from argus.proxy.models import Transaction

SEVERITIES = ("info", "low", "medium", "high")
DISCLAIMER = "These are potential investigation leads, not confirmed vulnerabilities. Verify each one by hand."


@dataclass
class Lead:
    category: str
    title: str
    detail: str = ""
    severity: str = "info"
    request_id: int | None = None


class Analyzer(Protocol):
    """Streaming analyzers: feed() sees every transaction once, finish() reports."""

    name: str

    def feed(self, txn: Transaction) -> None: ...
    def finish(self) -> list[Lead]: ...


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else 0
