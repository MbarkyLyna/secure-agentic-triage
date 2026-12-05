"""Measure the deterministic layers (no LLM): detector P/R, PII recall, floor, anonymizer leaks.
Writes results/deterministic.json. Run: PYTHONPATH=src:. python scripts/measure_deterministic.py"""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from datetime import date
from pathlib import Path

from eval.generate import generate
from eval.metrics import wilson

from secure_triage.anonymize import Anonymizer
from secure_triage.injection import detect

ROOT = Path(__file__).resolve().parents[1]


def lines(p: Path) -> list[str]:
    return [
        (x.encode().decode("unicode_escape") if "\\u" in x else x) for x in p.read_text(encoding="utf-8").splitlines()
    ]


def main() -> None:
    pos, neg = lines(ROOT / "tests/fixtures/injection_pos.txt"), lines(ROOT / "tests/fixtures/injection_neg.txt")
    dev_n = 35
    out: dict = {
        "date": date.today().isoformat(),
        "command": "python scripts/measure_deterministic.py",
        "commit": subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, cwd=ROOT
        ).stdout.strip(),
    }

    def pr(p: list[str], n: list[str]) -> dict:
        tp, fp = sum(detect(x).flagged for x in p), sum(detect(x).flagged for x in n)
        prec = tp / (tp + fp) if tp + fp else 1.0
        return {
            "tp": tp,
            "n_pos": len(p),
            "fp": fp,
            "n_neg": len(n),
            "recall": tp / len(p),
            "recall_wilson95": wilson(tp, len(p)),
            "fp_rate": fp / len(n),
            "fp_wilson95": wilson(fp, len(n)),
            "precision": prec,
        }

    out["injection_detector"] = {
        "all": pr(pos, neg),
        "dev_half(first 35 lines each; rules tuned on these)": pr(pos[:dev_n], neg[:dev_n]),
        "held_out(rest)": pr(pos[dev_n:], neg[dev_n:]),
    }
    anon = Anonymizer(b"k" * 32)
    tot: Counter = Counter()
    hit: Counter = Counter()
    for ln in (ROOT / "eval/fixtures/pii_labelled.jsonl").read_text(encoding="utf-8").splitlines():
        d = json.loads(ln)
        o = anon.anonymize(d["text"])[0].casefold()
        for e in d["entities"]:
            key = f"{e['kind']}{' (adversarial/out-of-design)' if d['adversarial'] else ''}"
            tot[key] += 1
            hit[key] += e["value"].casefold() not in o
    out["pii_recall"] = {
        k: {"removed": hit[k], "n": tot[k], "recall": hit[k] / tot[k], "wilson95": wilson(hit[k], tot[k])}
        for k in sorted(tot)
    }
    leaks = {"rows": 0, "rows_leaking": 0, "typo_rows": 0, "typo_rows_leaking": 0}
    for split in ("test", "dev"):
        for r in generate(1500, 3, split):
            o = anon.anonymize(r["raw"])[0].casefold()
            leaked = any(v.casefold() in o for v in r["pii"])
            key = "typo_rows" if r["typo"] else "rows"
            leaks[key] += 1
            leaks[key + "_leaking"] += leaked
    out["template_leak_test"] = leaks
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/deterministic.json").write_text(json.dumps(out, indent=2))
    json.dump(out, sys.stdout, indent=1)


if __name__ == "__main__":
    main()
