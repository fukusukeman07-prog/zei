from src.crowdstrike import InstalledApplication
from src.matcher import build_findings, group_by_software
from src.vulns import VulnRef


class FakeNVD:
    def find_vulnerabilities(self, product, version):
        return [
            VulnRef(
                cve_id="CVE-2023-1234",
                title="bug",
                cvss_score=9.8,
                severity="CRITICAL",
                url="https://nvd.nist.gov/vuln/detail/CVE-2023-1234",
                source="NVD",
                confidence="cpe",
            )
        ]


class FakeJVN:
    def search_by_keyword(self, keyword):
        return [
            VulnRef(
                cve_id="CVE-2023-1234",
                title="bug (JVN)",
                cvss_score=None,
                severity="UNKNOWN",
                url="https://jvndb.jvn.jp/x",
                source="JVN",
                confidence="keyword",
            )
        ]


def _inventory():
    return [
        InstalledApplication("h1", "PC-1", "7-Zip", "22.01", "Igor Pavlov"),
        InstalledApplication("h2", "PC-2", "7-Zip", "22.01", "Igor Pavlov"),
    ]


def test_group_by_software_dedupes_hosts():
    groups = group_by_software(_inventory())
    assert groups[("7-Zip", "22.01")] == ["PC-1", "PC-2"]


def test_build_findings_merges_sources_preferring_cpe_confidence():
    findings = build_findings(_inventory(), FakeNVD(), FakeJVN())

    assert len(findings) == 1
    finding = findings[0]
    assert finding.cve_id == "CVE-2023-1234"
    assert finding.confidence == "cpe"
    assert finding.cvss_score == 9.8
    assert finding.affected_hosts == ["PC-1", "PC-2"]
