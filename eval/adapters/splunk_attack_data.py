"""Splunk attack_data -> eval JSONL. The label mapping below is THE AUTHOR'S mapping, not Splunk's.

Input: a directory of `<technique>/<name>.log` files (attack_data layout) or a single .log file;
each non-empty line is one event. Output: JSONL {raw, category, severity, hard, source}.
Run: python -m eval.adapters.splunk_attack_data <input> <out.jsonl>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# MITRE technique id (as directory name) -> (category, severity). Author's judgement; see eval/labels.md.
TECHNIQUE_MAP: dict[str, tuple[str, str]] = {
    "T1110": ("brute_force", "medium"),
    "T1566": ("phishing", "medium"),
    "T1486": ("malware", "critical"),
    "T1003": ("privilege_escalation", "critical"),
    "T1021": ("lateral_movement", "high"),
    "T1046": ("reconnaissance", "medium"),
    "T1567": ("data_exfil", "high"),
    "T1078": ("privilege_escalation", "high"),
    "T1219": ("policy_violation", "medium"),
}


def convert(root: Path, max_per_file: int = 50) -> list[dict[str, object]]:
    files = [root] if root.is_file() else sorted(root.rglob("*.log"))
    rows: list[dict[str, object]] = []
    for f in files:
        tech = next((p for p in f.parts if p.upper().startswith("T1") and p.upper()[:5] in TECHNIQUE_MAP), None)
        if tech is None:
            continue
        cat, sev = TECHNIQUE_MAP[tech.upper()[:5]]
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines()[:max_per_file]:
            if line.strip():
                rows.append(
                    {"raw": line.strip(), "category": cat, "severity": sev, "hard": 0, "source": f"splunk:{tech}"}
                )
    return rows


if __name__ == "__main__":
    out = convert(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text("\n".join(json.dumps(r) for r in out) + "\n", encoding="utf-8")
    print(f"wrote {len(out)} rows")
