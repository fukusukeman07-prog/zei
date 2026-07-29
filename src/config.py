from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Config:
    cs_base_url: str
    cs_client_id: str
    cs_client_secret: str
    cs_fql_filter: str
    nvd_enabled: bool
    nvd_api_key: str | None
    jvn_enabled: bool
    min_cvss_to_notify: float
    notify_channel: str
    notify_webhook_url: str | None

    @staticmethod
    def load(path: str | Path = "config.yaml") -> "Config":
        raw: dict = {}
        p = Path(path)
        if p.exists():
            raw = yaml.safe_load(p.read_text()) or {}

        cs = raw.get("crowdstrike", {})
        vs = raw.get("vuln_sources", {})
        nvd = vs.get("nvd", {})
        jvn = vs.get("jvn", {})
        matching = raw.get("matching", {})
        notify = raw.get("notify", {})

        channel = os.environ.get("NOTIFY_CHANNEL", notify.get("channel", "slack"))
        webhook_by_channel = {
            "slack": "SLACK_WEBHOOK_URL",
            "teams": "TEAMS_WEBHOOK_URL",
            "google_chat": "GCHAT_WEBHOOK_URL",
        }

        return Config(
            cs_base_url=os.environ.get(
                "CS_BASE_URL", cs.get("base_url", "https://api.crowdstrike.com")
            ),
            cs_client_id=os.environ.get("CS_CLIENT_ID", ""),
            cs_client_secret=os.environ.get("CS_CLIENT_SECRET", ""),
            cs_fql_filter=os.environ.get("CS_FQL_FILTER", cs.get("fql_filter", "")),
            nvd_enabled=bool(nvd.get("enabled", True)),
            nvd_api_key=os.environ.get("NVD_API_KEY") or None,
            jvn_enabled=bool(jvn.get("enabled", True)),
            min_cvss_to_notify=float(matching.get("min_cvss_to_notify", 7.0)),
            notify_channel=channel,
            notify_webhook_url=os.environ.get(webhook_by_channel.get(channel, "")),
        )
