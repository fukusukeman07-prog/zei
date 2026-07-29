import responses

from src.vuln_jvn import JVNClient

SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns="http://purl.org/rss/1.0/"
         xmlns:sec="http://jvn.jp/rss/mod_sec.rdf#">
  <item rdf:about="https://jvndb.jvn.jp/ja/contents/2024/JVNDB-2024-000001.html">
    <title>Example Product における脆弱性</title>
    <link>https://jvndb.jvn.jp/ja/contents/2024/JVNDB-2024-000001.html</link>
    <sec:cvss score="7.5" severity="High" />
    <sec:identifier>CVE-2024-11111</sec:identifier>
  </item>
</rdf:RDF>
"""


@responses.activate
def test_search_by_keyword_parses_items():
    responses.add(
        responses.GET,
        "https://jvndb.jvn.jp/myjvn",
        body=SAMPLE_XML,
        status=200,
        content_type="application/xml",
    )

    client = JVNClient()
    results = client.search_by_keyword("Example Product 1.0")

    assert len(results) == 1
    finding = results[0]
    assert finding.cve_id == "CVE-2024-11111"
    assert finding.cvss_score == 7.5
    assert finding.severity == "HIGH"
    assert finding.source == "JVN"
