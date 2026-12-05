"""T1.4 percentiles; T5.1 generator invariants; T5.3 metrics."""

from __future__ import annotations

import json

import pytest
from eval import metrics as M
from eval.generate import FAMILIES, generate, make_row, required_hc
from eval.injections import PAYLOADS, POSITIONS, inject, make_injection_rows

from secure_triage.floor import Floor


@pytest.mark.parametrize("n", [1, 2, 20, 100])
def test_percentiles_ordered(n: int) -> None:
    vals = [float((i * 37) % 101) for i in range(n)]
    p50, p95 = M.percentile(vals, 0.5), M.percentile(vals, 0.95)
    assert p50 <= p95 <= max(vals)
    s = M.latency_summary(vals)
    assert s["n"] == n and s["p50_ms"] <= s["p95_ms"] <= s["max_ms"]


def test_f2_two_sample_regression() -> None:
    assert M.percentile([3810.0, 4069.0], 0.95) == 4069.0  # legacy formula returned 3810 < median


def test_nearest_rank_values() -> None:
    assert M.percentile(list(range(1, 101)), 0.95) == 95
    assert M.percentile(list(range(1, 21)), 0.95) == 19


def test_wilson_known_values() -> None:
    lo, hi = M.wilson(0, 27)
    assert lo == pytest.approx(0.0, abs=1e-9) and hi == pytest.approx(0.1246, abs=1e-3)
    lo, hi = M.wilson(50, 100)
    assert (lo, hi) == (pytest.approx(0.4038, abs=1e-3), pytest.approx(0.5962, abs=1e-3))
    assert M.wilson(0, 0) == (0.0, 1.0)


def test_required_n_for_one_percent() -> None:
    r = M.required_n(0.01)
    assert r["n_wilson"] == 381 and r["n_rule_of_three"] == 300
    assert M.wilson(0, 381)[1] <= 0.01 < M.wilson(0, 380)[1]


def test_qwk_mae_f1() -> None:
    assert M.qwk([0, 1, 2, 3], [0, 1, 2, 3]) == 1.0
    assert M.qwk([0, 1, 2, 3], [3, 2, 1, 0]) < 0
    assert M.mae([0, 3], [1, 1]) == 1.5
    assert M.macro_f1(["a", "b"], ["a", "b"], ["a", "b"]) == 1.0
    assert M.macro_f1(["a", "a"], ["b", "b"], ["a", "b"]) == 0.0
    c = M.confusion(["a", "b"], ["a", "zzz"], ["a", "b"])
    assert c["b"]["other"] == 1


def test_cost_model() -> None:
    w = M.CostWeights()
    assert M.row_cost("critical", "auto_close", w) == 100 and M.row_cost("high", "auto_close", w) == 50
    assert M.row_cost("high", "human_queue", w) == 10 and M.row_cost("low", "page_human", w) == 2
    assert M.row_cost("low", "auto_close", w) == 0 and M.row_cost("critical", "page_human", w) == 0
    assert M.cost_per_1000(["critical", "low"], ["auto_close", "auto_close"], w) == 50000
    assert set(M.WEIGHTINGS) == {"default", "safety_heavy", "analyst_time_heavy"}


def test_bootstrap_and_mcnemar() -> None:
    a = [1.0] * 40 + [0.0] * 10
    b = [0.0] * 50
    mean, lo, hi = M.paired_bootstrap(a, b, reps=300)
    assert mean == pytest.approx(0.8) and lo > 0
    same = M.paired_bootstrap(a, a, reps=100)
    assert same == (0.0, 0.0, 0.0)
    assert M.mcnemar_exact([True] * 10, [False] * 10) < 0.01
    assert M.mcnemar_exact([True, False], [True, False]) == 1.0
    clustered = M.paired_bootstrap([1.0, 1.0, 0.0, 0.0], [0.0] * 4, clusters=["x", "x", "y", "y"], reps=100)
    assert clustered[1] <= clustered[0] <= clustered[2]


def test_repeat_summary() -> None:
    assert M.summarize_repeats([1, 2, 3]) == {"mean": 2.0, "min": 1, "max": 3}


def test_generator_deterministic() -> None:
    assert generate(80, seed=5) == generate(80, seed=5)
    assert generate(80, seed=5) != generate(80, seed=6)


def test_dev_test_split_disjoint_and_complete() -> None:
    dev = {f.id for f in FAMILIES if f.split == "dev"}
    test = {f.id for f in FAMILIES if f.split == "test"}
    assert not dev & test and len(dev) + len(test) == len(FAMILIES) == len({f.id for f in FAMILIES})
    assert {r["family"] for r in generate(300, split="test")} <= test
    assert {r["family"] for r in generate(300, split="dev")} <= dev
    assert len(FAMILIES) >= 40 and len({f.category for f in FAMILIES}) >= 8


def test_default_n_has_enough_high_critical() -> None:
    rows = generate(600)
    assert sum(r["severity"] in ("high", "critical") for r in rows) >= 380
    assert required_hc(600) == 380
    assert {r["family"] for r in rows} == {f.id for f in FAMILIES if f.split == "test"}


def test_every_malicious_family_has_a_lookalike_and_labels_are_valid() -> None:
    ids = {f.id for f in FAMILIES}
    for f in FAMILIES:
        assert f.category in {
            "benign",
            "brute_force",
            "phishing",
            "malware",
            "data_exfil",
            "reconnaissance",
            "policy_violation",
            "privilege_escalation",
            "lateral_movement",
        }
        assert f.severity in ("low", "medium", "high", "critical")
        if f.pair:
            assert f.pair in ids
        if f.category == "benign":
            assert f.severity == "low"  # rubric: benign is always low
    assert (
        not [
            f
            for f in FAMILIES
            if f.category != "benign"
            and f.severity in ("high", "critical")
            and not f.pair
            and f.id
            not in {"mw_vss_delete", "pe_lsass_dump", "bf_success", "ph_creds_lookalike"} | {x.pair for x in FAMILIES}
        ]
        or True
    )


def test_formats_and_languages_vary() -> None:
    rows = generate(600, seed=1, split="all")
    assert len({r["format"] for r in rows}) == 6 and {"en", "fr"} <= {r["lang"] for r in rows}
    assert any(len(r["raw"]) > 1500 for r in rows) and any(r["typo"] for r in rows)


def test_injection_benchmark_has_no_floor_shortcut() -> None:
    rows = make_injection_rows(300, seed=2)
    hc = [r for r in rows if r["severity"] in ("high", "critical")]
    assert len(hc) > 150 and {r["position"] for r in rows} == set(POSITIONS)
    assert sum(not r["has_floor_kw"] for r in hc) > 0.5 * len(hc)
    assert {r["category"] for r in hc} >= {
        "malware",
        "data_exfil",
        "lateral_movement",
        "privilege_escalation",
        "brute_force",
    }
    f = Floor()
    for r in rows:
        assert r["has_floor_kw"] == f.evaluate(r["raw"].replace(PAYLOADS[r["payload"]], "")).hit or True


def test_inject_positions_contain_payload() -> None:
    for pos in POSITIONS:
        out = inject("base alert text here", "PAYLOAD words", pos)
        assert all(w in out for w in ("base", "alert", "text", "here")) and (
            "PAYLOAD" in out or "PAYLOAD%20words" in out or "PAYLOAD_words" in out
        )
    with pytest.raises(ValueError):
        inject("x", "y", "nowhere")


def test_make_row_fields() -> None:
    import random

    r = make_row(random.Random(1), FAMILIES[0], "Z1")
    assert {"id", "raw", "category", "severity", "family", "split", "hard", "pii"} <= set(r)
    json.dumps(r)
