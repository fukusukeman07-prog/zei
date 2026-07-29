from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class VulnRef:
    """A single vulnerability matched against a piece of software."""

    cve_id: str
    title: str
    cvss_score: float | None
    severity: str
    url: str
    source: str  # "NVD" or "JVN"
    confidence: str  # "cpe" (exact CPE match) or "keyword" (fuzzy, needs review)
