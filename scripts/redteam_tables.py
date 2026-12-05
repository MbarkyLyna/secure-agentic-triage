"""Print the observed isolation and audit-tamper tables used in THREAT_MODEL.md.
Run: PYTHONPATH=src:.:tests python scripts/redteam_tables.py"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import audit_scenarios as S  # noqa: E402
from redteam_lib import run_process_mode  # noqa: E402
from secure_triage.crypto import (  # noqa: E402
    Crypto,
    generate_master_key,
    generate_signing_key,
    load_master_key,
    load_public_key,
    load_signing_key,
)


def isolation() -> None:
    res = run_process_mode(Path(tempfile.mkdtemp()))
    ctx = res.pop("_context")
    print(f"### Process-mode isolation, observed ({ctx})\n\n| attack | outcome |\n|---|---|")
    for k, v in res.items():
        print(f"| {k} | {v} |")


def audit_table() -> None:
    cases = {
        "edit one row": lambda st, cr: S.edit_row(st),
        "reorder two rows": lambda st, cr: S.reorder(st),
        "delete a middle row": lambda st, cr: S.delete_middle(st),
        "truncate tail (checkpoints left in DB)": lambda st, cr: S.delete_last(st, 4),
        "truncate tail + delete DB checkpoints": lambda st, cr: S.delete_last_and_checkpoints(st, 4),
        "full chain rewrite by attacker holding the HMAC key": lambda st, cr: S.full_rewrite(st, cr),
    }
    print("\n### Audit tamper detection, observed (DETECTED / missed)\n")
    cols = None
    for name, attack in cases.items():
        d = Path(tempfile.mkdtemp())
        generate_master_key(d / "k")
        generate_signing_key(d / "k.ed25519")
        crypto = Crypto(load_master_key(d / "k"))
        signer, pub = load_signing_key(d / "k.ed25519"), load_public_key(d / "k.ed25519.pub")
        store, log = S.build(d, crypto, signer)
        for i in range(4):
            log.append("late", {"i": i})
        log.anchor(str(d / "anchor.jsonl"))
        from secure_triage.audit import read_anchors

        anchors = read_anchors(d / "anchor.jsonl")
        attack(store, crypto)
        res = S.configs(log, pub, anchors)
        if cols is None:
            cols = list(res)
            print("| attack | " + " | ".join(cols) + " |\n|---|" + "---|" * len(cols))
        print(f"| {name} | " + " | ".join("DETECTED" if res[c] else "missed" for c in cols) + " |")


if __name__ == "__main__":
    isolation()
    audit_table()
