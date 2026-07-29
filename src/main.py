from __future__ import annotations

import argparse
import sys

from .config import Config
from .crowdstrike import CrowdStrikeClient
from .matcher import build_findings
from .notify import notify
from .state import diff_new_findings, load_known_keys, save_state
from .vuln_jvn import JVNClient
from .vuln_nvd import NVDClient

STATE_PATH = "data/known_findings.json"


def run(config: Config, state_path: str = STATE_PATH, dry_run: bool = False) -> int:
    cs = CrowdStrikeClient(
        config.cs_base_url, config.cs_client_id, config.cs_client_secret
    )
    inventory = list(cs.list_installed_applications(config.cs_fql_filter))
    print(f"取得したインストール済みソフトウェア件数: {len(inventory)}")

    nvd_client = NVDClient(config.nvd_api_key) if config.nvd_enabled else None
    jvn_client = JVNClient() if config.jvn_enabled else None

    findings = build_findings(inventory, nvd_client, jvn_client)
    findings = [
        f
        for f in findings
        if f.cvss_score is None or f.cvss_score >= config.min_cvss_to_notify
    ]
    print(f"検知した脆弱性件数(閾値以上): {len(findings)}")

    previous_keys = load_known_keys(state_path)
    new_findings = diff_new_findings(previous_keys, findings)
    print(f"うち新規: {len(new_findings)}")

    if not dry_run:
        save_state(state_path, findings)
        notify(config.notify_channel, config.notify_webhook_url, new_findings)

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CrowdStrike installed software vulnerability scanner")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--state", default=STATE_PATH)
    parser.add_argument(
        "--dry-run", action="store_true", help="fetch and print but don't notify or save state"
    )
    args = parser.parse_args()

    config = Config.load(args.config)
    if not config.cs_client_id or not config.cs_client_secret:
        print("CS_CLIENT_ID / CS_CLIENT_SECRET が設定されていません", file=sys.stderr)
        return 1

    return run(config, args.state, args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
