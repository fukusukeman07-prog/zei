from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable

from .crowdstrike import InstalledApplication
from .vuln_jvn import JVNClient
from .vuln_nvd import NVDClient
from .vulns import VulnRef

_CONFIDENCE_RANK = {"cpe": 1, "keyword": 0}


@dataclass
class Finding:
    cve_id: str
    software_name: str
    software_version: str
    cvss_score: float | None
    severity: str
    url: str
    sources: list[str]
    confidence: str
    affected_hosts: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        """Stable identity for state diffing (same CVE + same software)."""
        return f"{self.cve_id}|{self.software_name}|{self.software_version}"


def group_by_software(
    inventory: Iterable[InstalledApplication],
) -> dict[tuple[str, str], list[str]]:
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for app in inventory:
        key = (app.name, app.version)
        host = app.hostname or app.host_id
        if host not in groups[key]:
            groups[key].append(host)
    return groups


def _merge_vuln_refs(refs: list[VulnRef]) -> dict[str, VulnRef]:
    best: dict[str, VulnRef] = {}
    for ref in refs:
        current = best.get(ref.cve_id)
        if current is None:
            best[ref.cve_id] = ref
            continue
        if _CONFIDENCE_RANK[ref.confidence] > _CONFIDENCE_RANK[current.confidence]:
            best[ref.cve_id] = ref
        elif current.cvss_score is None and ref.cvss_score is not None:
            best[ref.cve_id] = ref
    return best


def build_findings(
    inventory: Iterable[InstalledApplication],
    nvd_client: NVDClient | None,
    jvn_client: JVNClient | None,
) -> list[Finding]:
    findings: list[Finding] = []
    for (name, version), hosts in group_by_software(inventory).items():
        refs: list[VulnRef] = []
        if nvd_client is not None:
            refs.extend(nvd_client.find_vulnerabilities(name, version))
        if jvn_client is not None:
            refs.extend(jvn_client.search_by_keyword(f"{name} {version}"))

        for cve_id, ref in _merge_vuln_refs(refs).items():
            findings.append(
                Finding(
                    cve_id=cve_id,
                    software_name=name,
                    software_version=version,
                    cvss_score=ref.cvss_score,
                    severity=ref.severity,
                    url=ref.url,
                    sources=[ref.source],
                    confidence=ref.confidence,
                    affected_hosts=hosts,
                )
            )
    return findings
