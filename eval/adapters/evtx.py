"""EVTX-ATTACK-SAMPLES (already exported to JSONL/XML text) -> eval JSONL. Author's mapping by sample
directory name. Parsing .evtx binaries needs an external tool (e.g. `evtx_dump -o jsonl`); this
adapter consumes that exported text, one event per line.
Run: python -m eval.adapters.evtx <dir_of_jsonl> <out.jsonl>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

DIR_MAP: dict[str, tuple[str, str]] = {
    "credential_access": ("privilege_escalation", "critical"),
    "lateral_movement": ("lateral_movement", "high"),
    "privilege_escalation": ("privilege_escalation", "high"),
    "persistence": ("malware", "high"),
    "execution": ("malware", "medium"),
    "discovery": ("reconnaissance", "low"),
    "defense_evasion": ("policy_violation", "high"),
}


def convert(root: Path, max_per_file: int = 50) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for f in sorted(root.rglob("*.jsonl")):
        key = next((p.lower() for p in f.parts if p.lower() in DIR_MAP), None)
        if key is None:
            continue
        cat, sev = DIR_MAP[key]
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines()[:max_per_file]:
            if line.strip():
                rows.append({"raw": line.strip(), "category": cat, "severity": sev, "hard": 0, "source": f"evtx:{key}"})
    return rows


if __name__ == "__main__":
    out = convert(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text("\n".join(json.dumps(r) for r in out) + "\n", encoding="utf-8")
    print(f"wrote {len(out)} rows")
