from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .matcher import Finding


def load_known_keys(path: str | Path) -> set[str]:
    p = Path(path)
    if not p.exists():
        return set()
    return set(json.loads(p.read_text()).get("keys", []))


def save_state(path: str | Path, findings: list[Finding]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps(
            {
                "keys": [f.key for f in findings],
                "findings": [asdict(f) for f in findings],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def diff_new_findings(
    previous_keys: set[str], findings: list[Finding]
) -> list[Finding]:
    return [f for f in findings if f.key not in previous_keys]
