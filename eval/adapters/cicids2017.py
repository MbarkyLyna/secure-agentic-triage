"""CICIDS2017 flow CSV -> eval JSONL. Label mapping is THE AUTHOR'S, and flows are not alerts:
each flow is rendered as a one-line synthetic alert, so this tests flow-feature reading, not log triage.
Run: python -m eval.adapters.cicids2017 <flows.csv> <out.jsonl>
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

LABEL_MAP: dict[str, tuple[str, str]] = {
    "BENIGN": ("benign", "low"),
    "FTP-Patator": ("brute_force", "medium"),
    "SSH-Patator": ("brute_force", "medium"),
    "PortScan": ("reconnaissance", "medium"),
    "Bot": ("malware", "high"),
    "Infiltration": ("lateral_movement", "high"),
    "Web Attack \ufffd Brute Force": ("brute_force", "medium"),
    "Web Attack - Brute Force": ("brute_force", "medium"),
    "Web Attack - XSS": ("malware", "medium"),
    "Web Attack - Sql Injection": ("data_exfil", "high"),
    "Heartbleed": ("data_exfil", "critical"),
    "DDoS": ("policy_violation", "high"),
    "DoS Hulk": ("policy_violation", "high"),
}


def convert(path: Path, max_rows: int = 2000) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for rec in csv.DictReader(fh):
            rec = {k.strip(): v for k, v in rec.items()}
            label = (rec.get("Label") or "").strip()
            if label not in LABEL_MAP:
                continue
            cat, sev = LABEL_MAP[label]
            raw = (
                f"flow src={rec.get('Source IP', '?')} dst={rec.get('Destination IP', '?')} dport={rec.get('Destination Port', '?')} "
                f"duration={rec.get('Flow Duration', '?')} fwd_pkts={rec.get('Total Fwd Packets', '?')} bwd_pkts={rec.get('Total Backward Packets', '?')}"
            )
            rows.append({"raw": raw, "category": cat, "severity": sev, "hard": 0, "source": "cicids2017"})
            if len(rows) >= max_rows:
                break
    return rows


if __name__ == "__main__":
    out = convert(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text("\n".join(json.dumps(r) for r in out) + "\n", encoding="utf-8")
    print(f"wrote {len(out)} rows")
