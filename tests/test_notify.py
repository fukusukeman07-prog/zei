import responses

from src.matcher import Finding
from src.notify import build_message, notify


def _finding():
    return Finding(
        cve_id="CVE-2023-1234",
        software_name="7-Zip",
        software_version="22.01",
        cvss_score=9.8,
        severity="CRITICAL",
        url="https://nvd.nist.gov/vuln/detail/CVE-2023-1234",
        sources=["NVD"],
        confidence="cpe",
        affected_hosts=["PC-1", "PC-2"],
    )


def test_build_message_empty_when_no_findings():
    assert build_message([]) == ""


def test_build_message_includes_key_fields():
    text = build_message([_finding()])
    assert "CVE-2023-1234" in text
    assert "CRITICAL" in text
    assert "7-Zip" in text
    assert "PC-1" in text


@responses.activate
def test_notify_posts_to_slack_webhook():
    responses.add(responses.POST, "https://hooks.slack.com/x", status=200)

    notify("slack", "https://hooks.slack.com/x", [_finding()])

    assert len(responses.calls) == 1


def test_notify_skips_when_no_webhook_configured():
    # Should not raise even though no requests mock is registered.
    notify("slack", None, [_finding()])


def test_notify_skips_when_no_new_findings():
    notify("slack", "https://hooks.slack.com/x", [])
