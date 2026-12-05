"""Shadow-mode comparison: what the model WOULD have decided vs what the analysts decided (gate item 8)."""

from __future__ import annotations

from typing import Any

from .store import Store

ESCALATED = {"human_queue", "page_human"}


def compare(store: Store, analyst: dict[str, str]) -> dict[str, Any]:
    """Join shadow records with analyst decisions by alert id. Only records written in shadow mode are compared."""
    shadow: dict[str, str] = {}
    for alert_id, rec in store.iter_records():
        if rec.get("shadow") and rec.get("would_have_decided"):
            shadow[alert_id] = str(rec["would_have_decided"])
    matrix: dict[str, dict[str, int]] = {}
    agree = closed_but_escalated = escalated_but_closed = n = 0
    for alert_id, theirs in analyst.items():
        mine = shadow.get(alert_id)
        if mine is None:
            continue
        n += 1
        matrix.setdefault(mine, {}).setdefault(theirs, 0)
        matrix[mine][theirs] += 1
        agree += mine == theirs
        closed_but_escalated += mine == "auto_close" and theirs in ESCALATED
        escalated_but_closed += mine in ESCALATED and theirs == "auto_close"
    return {
        "n_compared": n,
        "unmatched_analyst_ids": sum(1 for i in analyst if i not in shadow),
        "unmatched_shadow_ids": sum(1 for i in shadow if i not in analyst),
        "agreement": (agree / n) if n else None,
        "model_closed_analyst_escalated": closed_but_escalated,  # the dangerous cell: a missed alert
        "model_escalated_analyst_closed": escalated_but_closed,  # analyst workload, not risk
        "matrix_model_by_analyst": matrix,
    }
