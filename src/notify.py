from __future__ import annotations

import requests

from .matcher import Finding

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def build_message(findings: list[Finding]) -> str:
    if not findings:
        return ""

    ordered = sorted(
        findings,
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), -(f.cvss_score or 0)),
    )
    lines = [f"*新規に検知された脆弱性: {len(ordered)} 件*"]
    for f in ordered:
        score = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "?"
        hosts = ", ".join(f.affected_hosts[:5])
        if len(f.affected_hosts) > 5:
            hosts += f" ほか{len(f.affected_hosts) - 5}台"
        note = "" if f.confidence == "cpe" else " (要確認: あいまい一致)"
        lines.append(
            f"- [{f.severity} {score}] {f.cve_id} — {f.software_name} "
            f"{f.software_version} @ {hosts}{note}\n  {f.url}"
        )
    return "\n".join(lines)


def send_slack(webhook_url: str, text: str) -> None:
    resp = requests.post(webhook_url, json={"text": text}, timeout=30)
    resp.raise_for_status()


def send_teams(webhook_url: str, text: str) -> None:
    # Classic Office 365 Connector webhook payload shape. If your Teams channel
    # uses a Power Automate "Workflows" webhook instead, it expects an Adaptive
    # Card payload rather than {"text": ...} — adjust here if so.
    resp = requests.post(webhook_url, json={"text": text}, timeout=30)
    resp.raise_for_status()


def send_google_chat(webhook_url: str, text: str) -> None:
    resp = requests.post(webhook_url, json={"text": text}, timeout=30)
    resp.raise_for_status()


_SENDERS = {
    "slack": send_slack,
    "teams": send_teams,
    "google_chat": send_google_chat,
}


def notify(channel: str, webhook_url: str | None, findings: list[Finding]) -> None:
    text = build_message(findings)
    if not text:
        return
    if channel == "none" or not webhook_url:
        return
    sender = _SENDERS.get(channel)
    if sender is None:
        raise ValueError(f"unknown notify channel: {channel}")
    sender(webhook_url, text)
