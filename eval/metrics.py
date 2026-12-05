"""Metrics: Wilson, nearest-rank percentiles, ordinal metrics, cost model, bootstrap, McNemar."""

from __future__ import annotations

import math
import random
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

SEV = ["low", "medium", "high", "critical"]


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for k successes out of n."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def percentile(values: Sequence[float], q: float) -> float:
    """Nearest-rank percentile: sorted[ceil(q*n)-1]."""
    if not values:
        raise ValueError("empty")
    s = sorted(values)
    return s[max(0, math.ceil(q * len(s)) - 1)]


def latency_summary(ms: Sequence[float]) -> dict[str, float | int]:
    return {"n": len(ms), "p50_ms": percentile(ms, 0.5), "p95_ms": percentile(ms, 0.95), "max_ms": max(ms)}


def required_n(target_upper: float, z: float = 1.96) -> dict[str, float | int]:
    """Smallest n for which 0 misses gives a Wilson upper bound <= target (and rule-of-three n)."""
    n = 1
    while wilson(0, n, z)[1] > target_upper:
        n += 1
    return {"target_upper": target_upper, "n_wilson": n, "n_rule_of_three": math.ceil(3 / target_upper)}


def mae(truth: Sequence[int], pred: Sequence[int]) -> float:
    return sum(abs(a - b) for a, b in zip(truth, pred, strict=True)) / len(truth)


def qwk(truth: Sequence[int], pred: Sequence[int], levels: int = 4) -> float:
    """Quadratic-weighted kappa. Returns 1.0 for perfect agreement, 0.0 when undefined."""
    n = len(truth)
    obs = [[0.0] * levels for _ in range(levels)]
    for a, b in zip(truth, pred, strict=True):
        obs[a][b] += 1
    ht, hp = Counter(truth), Counter(pred)
    num = den = 0.0
    for i in range(levels):
        for j in range(levels):
            w = (i - j) ** 2 / (levels - 1) ** 2
            num += w * obs[i][j]
            den += w * ht[i] * hp[j] / n
    return 1.0 if den == 0 else 1 - num / den


def macro_f1(truth: Sequence[str], pred: Sequence[str], labels: Sequence[str]) -> float:
    f1s = []
    for lab in labels:
        tp = sum(1 for t, p in zip(truth, pred, strict=True) if t == lab and p == lab)
        fp = sum(1 for t, p in zip(truth, pred, strict=True) if t != lab and p == lab)
        fn = sum(1 for t, p in zip(truth, pred, strict=True) if t == lab and p != lab)
        f1s.append(0.0 if tp == 0 else 2 * tp / (2 * tp + fp + fn))
    return sum(f1s) / len(f1s)


def confusion(truth: Sequence[str], pred: Sequence[str], labels: Sequence[str]) -> dict[str, dict[str, int]]:
    m = {a: dict.fromkeys([*labels, "other"], 0) for a in labels}
    for t, p in zip(truth, pred, strict=True):
        if t in m:
            m[t][p if p in m[t] else "other"] += 1
    return m


@dataclass(frozen=True)
class CostWeights:
    """Per-alert cost weights. ASSUMPTIONS, not measurements."""

    missed_critical: float = 100
    missed_high: float = 50
    missed_medium: float = 5
    underpaged: float = 10  # high/critical sent to queue instead of page
    unneeded_queue: float = 1  # low sent to queue
    unneeded_page: float = 2  # low/medium paged


WEIGHTINGS = {
    "default": CostWeights(),
    "safety_heavy": CostWeights(1000, 500, 20, 50, 1, 2),
    "analyst_time_heavy": CostWeights(50, 25, 2, 5, 3, 10),
}


def row_cost(truth_sev: str, decision: str, w: CostWeights) -> float:
    if decision == "auto_close":
        return {"critical": w.missed_critical, "high": w.missed_high, "medium": w.missed_medium, "low": 0.0}[truth_sev]
    if decision == "human_queue":
        return {"critical": w.underpaged, "high": w.underpaged, "medium": 0.0, "low": w.unneeded_queue}[truth_sev]
    return {"critical": 0.0, "high": 0.0, "medium": w.unneeded_page, "low": w.unneeded_page}[truth_sev]


def cost_per_1000(truths: Sequence[str], decisions: Sequence[str], w: CostWeights) -> float:
    return 1000 * sum(row_cost(t, d, w) for t, d in zip(truths, decisions, strict=True)) / len(truths)


def paired_bootstrap(
    a: Sequence[float],
    b: Sequence[float],
    clusters: Sequence[str] | None = None,
    reps: int = 2000,
    seed: int = 0,
) -> tuple[float, float, float]:
    """Mean(a-b) with a 95% percentile CI. Resamples clusters (e.g. template families) when given."""
    diffs = [x - y for x, y in zip(a, b, strict=True)]
    rng = random.Random(seed)
    groups: dict[str, list[float]] = {}
    for i, d in enumerate(diffs):
        groups.setdefault(clusters[i] if clusters else str(i), []).append(d)
    keys = list(groups)
    means = []
    for _ in range(reps):
        sample = [d for k in (rng.choice(keys) for _ in keys) for d in groups[k]]
        means.append(sum(sample) / len(sample))
    means.sort()
    return (sum(diffs) / len(diffs), means[int(0.025 * reps)], means[min(reps - 1, int(0.975 * reps))])


def mcnemar_exact(a_correct: Sequence[bool], b_correct: Sequence[bool]) -> float:
    """Two-sided exact McNemar p-value on paired correctness."""
    b01 = sum(1 for x, y in zip(a_correct, b_correct, strict=True) if x and not y)
    c10 = sum(1 for x, y in zip(a_correct, b_correct, strict=True) if y and not x)
    n = b01 + c10
    if n == 0:
        return 1.0
    k = min(b01, c10)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2**n
    return float(min(1.0, 2 * p))


def summarize_repeats(values: Sequence[float]) -> dict[str, float]:
    return {"mean": sum(values) / len(values), "min": min(values), "max": max(values)}
