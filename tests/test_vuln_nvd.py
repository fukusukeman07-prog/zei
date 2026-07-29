import responses

from src.vuln_nvd import NVDClient


@responses.activate
def test_find_vulnerabilities_uses_exact_cpe_match():
    responses.add(
        responses.GET,
        "https://services.nvd.nist.gov/rest/json/cpes/2.0",
        json={
            "products": [
                {"cpe": {"cpeName": "cpe:2.3:a:7-zip:7-zip:22.01:*:*:*:*:*:*:*"}},
                {"cpe": {"cpeName": "cpe:2.3:a:7-zip:7-zip:21.07:*:*:*:*:*:*:*"}},
            ]
        },
        status=200,
    )
    responses.add(
        responses.GET,
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        json={
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2023-1234",
                        "descriptions": [{"lang": "en", "value": "some bug"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                            ]
                        },
                    }
                }
            ]
        },
        status=200,
    )

    client = NVDClient(api_key="key")
    results = client.find_vulnerabilities("7-zip", "22.01")

    assert len(results) == 1
    assert results[0].cve_id == "CVE-2023-1234"
    assert results[0].cvss_score == 9.8
    assert results[0].confidence == "cpe"


@responses.activate
def test_find_vulnerabilities_falls_back_to_keyword_search():
    responses.add(
        responses.GET,
        "https://services.nvd.nist.gov/rest/json/cpes/2.0",
        json={"products": []},
        status=200,
    )
    responses.add(
        responses.GET,
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        json={
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-9999",
                        "descriptions": [],
                        "metrics": {},
                    }
                }
            ]
        },
        status=200,
    )

    client = NVDClient(api_key="key")
    results = client.find_vulnerabilities("SomeApp", "1.0")

    assert results[0].confidence == "keyword"
    assert results[0].severity == "UNKNOWN"
    assert results[0].cvss_score is None
