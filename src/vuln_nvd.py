from __future__ import annotations

import time

import requests

from .vulns import VulnRef

CPE_API = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD rate limits: 50 requests / 30s with an API key, 5 requests / 30s without.
# https://nvd.nist.gov/developers/start-here
MIN_INTERVAL_WITH_KEY = 0.6
MIN_INTERVAL_WITHOUT_KEY = 6.0


class NVDClient:
    def __init__(self, api_key: str | None = None):
        self.api_key = api_key
        self._min_interval = (
            MIN_INTERVAL_WITH_KEY if api_key else MIN_INTERVAL_WITHOUT_KEY
        )
        self._last_request = 0.0
        self._session = requests.Session()

    def _get(self, url: str, params: dict) -> dict:
        wait = self._min_interval - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        headers = {"apiKey": self.api_key} if self.api_key else {}
        resp = self._session.get(url, params=params, headers=headers, timeout=30)
        self._last_request = time.monotonic()
        resp.raise_for_status()
        return resp.json()

    def find_matching_cpes(self, product: str, version: str) -> list[str]:
        """Search the CPE dictionary for CPEs of `product` whose version
        component equals `version`. Returns exact-match CPE 2.3 names only.
        """
        body = self._get(CPE_API, {"keywordSearch": product, "resultsPerPage": 200})
        matches = []
        for entry in body.get("products", []):
            cpe_name = entry.get("cpe", {}).get("cpeName", "")
            parts = cpe_name.split(":")
            if len(parts) > 5 and parts[5] == version:
                matches.append(cpe_name)
        return matches

    def get_cves_for_cpe(self, cpe_name: str) -> list[VulnRef]:
        body = self._get(CVE_API, {"cpeName": cpe_name, "resultsPerPage": 200})
        return [_parse_cve(v["cve"], "cpe") for v in body.get("vulnerabilities", [])]

    def search_cves_by_keyword(self, keyword: str) -> list[VulnRef]:
        """Lower-confidence fallback when no exact CPE match was found."""
        body = self._get(
            CVE_API, {"keywordSearch": keyword, "resultsPerPage": 50}
        )
        return [
            _parse_cve(v["cve"], "keyword") for v in body.get("vulnerabilities", [])
        ]

    def find_vulnerabilities(self, product: str, version: str) -> list[VulnRef]:
        cpes = self.find_matching_cpes(product, version)
        if cpes:
            results: list[VulnRef] = []
            for cpe_name in cpes:
                results.extend(self.get_cves_for_cpe(cpe_name))
            return results
        return self.search_cves_by_keyword(f"{product} {version}")


def _parse_cve(cve: dict, confidence: str) -> VulnRef:
    title = next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "",
    )
    score, severity = _best_cvss(cve.get("metrics", {}))
    return VulnRef(
        cve_id=cve["id"],
        title=title,
        cvss_score=score,
        severity=severity,
        url=f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
        source="NVD",
        confidence=confidence,
    )


def _best_cvss(metrics: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0]["cvssData"]
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or _severity_from_score(score)
            return score, severity
    return None, "UNKNOWN"


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"
