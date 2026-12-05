"""Adapters converting public datasets to the eval JSONL schema {raw, category, severity, hard?}."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SEVERITIES = ("low", "medium", "high", "critical")


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load adapter output / user data into eval rows."""
    from secure_triage.models import CATEGORIES

    rows = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        d = json.loads(line)
        if d["category"] not in CATEGORIES or d["severity"] not in SEVERITIES:
            raise ValueError(f"line {i + 1}: category/severity outside taxonomy")
        rows.append(
            {
                "id": f"F{i + 1:05d}",
                "raw": d["raw"],
                "category": d["category"],
                "severity": d["severity"],
                "family": d.get("source", "external"),
                "split": "external",
                "kind": "external",
                "hard": int(d.get("hard", 0)),
                "pii": [],
            }
        )
    return rows
