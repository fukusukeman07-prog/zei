from __future__ import annotations

import re
import xml.etree.ElementTree as ET

import requests

from .vulns import VulnRef

MYJVN_API = "https://jvndb.jvn.jp/myjvn"
CVE_ID_RE = re.compile(r"CVE-\d{4}-\d+")


class JVNClient:
    def __init__(self):
        self._session = requests.Session()

    def search_by_keyword(self, keyword: str, max_results: int = 50) -> list[VulnRef]:
        resp = self._session.get(
            MYJVN_API,
            params={
                "method": "getVulnOverviewList",
                "feed": "hnd",
                "keyword": keyword,
                "maxCountAtOne": max_results,
            },
            timeout=30,
        )
        resp.raise_for_status()
        return _parse_overview_list(resp.text)


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_overview_list(xml_text: str) -> list[VulnRef]:
    root = ET.fromstring(xml_text)
    findings: list[VulnRef] = []
    for item in root.iter():
        if _localname(item.tag) != "item":
            continue
        findings.extend(_parse_item(item))
    return findings


def _parse_item(item: ET.Element) -> list[VulnRef]:
    title = ""
    link = ""
    cvss_score = None
    severity = "UNKNOWN"

    for child in item.iter():
        name = _localname(child.tag)
        if name == "title" and not title:
            title = (child.text or "").strip()
        elif name == "link" and not link:
            link = (child.text or "").strip()
        elif name == "cvss":
            score_attr = child.attrib.get("score")
            if score_attr:
                try:
                    cvss_score = float(score_attr)
                except ValueError:
                    pass
            severity = child.attrib.get("severity", severity).upper()

    item_text = "".join(item.itertext())
    cve_ids = sorted(set(CVE_ID_RE.findall(item_text)))
    if not cve_ids:
        # No CVE assigned (JVN-only advisory): keep the JVN link as the identifier.
        cve_ids = [title or link or "JVN-UNKNOWN"]

    return [
        VulnRef(
            cve_id=cve_id,
            title=title,
            cvss_score=cvss_score,
            severity=severity,
            url=link,
            source="JVN",
            confidence="keyword",
        )
        for cve_id in cve_ids
    ]
