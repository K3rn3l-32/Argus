"""Passive analysis: stream captured traffic through analyzers, collect leads."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from argus.analyzer.authentication import AuthAnalyzer
from argus.analyzer.endpoints import EndpointAnalyzer
from argus.analyzer.headers import HeaderAnalyzer
from argus.analyzer.leads import DISCLAIMER, Lead, severity_rank
from argus.analyzer.parameters import ParameterAnalyzer
from argus.analyzer.patterns import ResponseAnalyzer
from argus.analyzer.secrets import SecretAnalyzer
from argus.proxy.models import Transaction

__all__ = ["AnalysisResult", "run_analysis", "Lead", "DISCLAIMER", "severity_rank"]


@dataclass
class AnalysisResult:
    leads: list[Lead] = field(default_factory=list)
    endpoints: EndpointAnalyzer = field(default_factory=EndpointAnalyzer)
    parameters: ParameterAnalyzer = field(default_factory=ParameterAnalyzer)
    auth: AuthAnalyzer = field(default_factory=AuthAnalyzer)
    analyzed: int = 0


def run_analysis(transactions: Iterable[Transaction]) -> AnalysisResult:
    """One streaming pass over the traffic; memory use does not grow with body sizes."""
    result = AnalysisResult()
    analyzers = [result.endpoints, result.parameters, HeaderAnalyzer(), result.auth, ResponseAnalyzer(), SecretAnalyzer()]
    for txn in transactions:
        result.analyzed += 1
        for a in analyzers:
            try:
                a.feed(txn)
            except Exception as e:  # one analyzer must never take down the others
                import logging
                logging.getLogger("argus.analyzer").error("analyzer %s failed (%s)", a.name, type(e).__name__)
    for a in analyzers:
        result.leads += a.finish()
    result.leads.sort(key=lambda l: (-severity_rank(l.severity), l.category, l.title))
    return result
