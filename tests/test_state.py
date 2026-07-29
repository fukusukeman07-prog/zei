import json

from src.matcher import Finding
from src.state import diff_new_findings, load_known_keys, save_state


def _finding(cve_id="CVE-2023-1234"):
    return Finding(
        cve_id=cve_id,
        software_name="7-Zip",
        software_version="22.01",
        cvss_score=9.8,
        severity="CRITICAL",
        url="https://nvd.nist.gov/vuln/detail/" + cve_id,
        sources=["NVD"],
        confidence="cpe",
        affected_hosts=["PC-1"],
    )


def test_diff_new_findings_returns_only_unseen():
    previous = {_finding("CVE-2023-0001").key}
    findings = [_finding("CVE-2023-0001"), _finding("CVE-2023-0002")]

    new = diff_new_findings(previous, findings)

    assert [f.cve_id for f in new] == ["CVE-2023-0002"]


def test_save_and_load_state_roundtrip(tmp_path):
    path = tmp_path / "state.json"
    findings = [_finding("CVE-2023-0001")]

    save_state(path, findings)
    keys = load_known_keys(path)

    assert keys == {findings[0].key}
    assert json.loads(path.read_text())["findings"][0]["cve_id"] == "CVE-2023-0001"


def test_load_known_keys_missing_file_returns_empty_set(tmp_path):
    assert load_known_keys(tmp_path / "missing.json") == set()
