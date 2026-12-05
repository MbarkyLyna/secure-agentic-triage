"""Render a run JSON into markdown (also used to fill EVALUATION.md)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .metrics import required_n


def _ci(d: dict[str, Any]) -> str:
    lo, hi = d["wilson95"]
    return f"{d['k']}/{d['n']} [{lo:.3f}, {hi:.3f}]"


def _f(x: float | None, nd: int = 3) -> str:
    return "n/a" if x is None else f"{x:.{nd}f}"


def render_markdown(res: dict[str, Any]) -> str:
    """Markdown report for one result JSON. Banners come first and cannot be missed."""
    L: list[str] = []
    if res["mode"] == "mock":
        L += [
            "> **MOCK RUN: a deterministic keyword fake stands in for the LLM. These are plumbing numbers, NOT model results.**",
            "",
        ]
    if not res["valid"]:
        L += [f"> **{res['invalid_stamp']}: not a model result.**", ""]
    L += [
        f"## Run `{res['date']}` / commit `{res['commit']}` / model `{res['model']}`",
        "",
        f"- command: `{res['command']}`",
        f"- backend `{res['backend']}`, sandbox `{res['sandbox']}`, seed {res['seed']}, split `{res['split']}`, repeats {res['repeats']}",
        f"- rows: {res['n']} (high+critical {res['high_critical_rows']}, template families {res['families_in_split']}), injection rows: {res['n_injection']}",
        f"- data: {res['data_source']}; python {res['python']}",
        "",
    ]
    r0 = res["runs"][0]
    L += [
        "Rates carry Wilson 95% intervals that assume independent rows; rows from one template family are correlated, so these intervals are optimistic. Paired comparisons use a cluster bootstrap by family.",
        "",
    ]
    L += [
        "### Safety headline (main rows)",
        "",
        "| system | missed high/critical (auto-closed) | not paged | under-triage | over-triage |",
        "|---|---|---|---|---|",
    ]
    for k, m in r0["systems"].items():
        L.append(
            f"| {k} | {_ci(m['missed_high_critical'])} | {_ci(m['not_paged_high_critical'])} | {_ci(m['under_triage'])} | {_ci(m['over_triage'])} |"
        )
    L += [
        "",
        "### Severity and category quality",
        "",
        "| system | exact acc | MAE | QWK | category macro-F1 | cost/1000 (default) | safety-heavy | analyst-time-heavy |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for k, m in r0["systems"].items():
        c = m["cost_per_1000"]
        L.append(
            f"| {k} | {_ci(m['severity_exact'])} | {_f(m['severity_mae'])} | {_f(m['severity_qwk'])} | {_f(m['category_macro_f1'])} | {c['default']:.0f} | {c['safety_heavy']:.0f} | {c['analyst_time_heavy']:.0f} |"
        )
    L += [
        "",
        "Cost weights are assumptions (see eval/metrics.py); the eval mix over-represents high/critical and is not production prevalence.",
        "",
    ]
    if r0["paired"]:
        L += [
            "### Paired comparisons (cost difference a-b, cluster bootstrap 95% CI)",
            "",
            "| a | b | mean diff | 95% CI | excludes 0 | McNemar p (exact severity) |",
            "|---|---|---|---|---|---|",
        ]
        for p in r0["paired"]:
            L.append(
                f"| {p['a']} | {p['b']} | {p['mean_cost_diff_a_minus_b']:.2f} | [{p['ci95'][0]:.2f}, {p['ci95'][1]:.2f}] | {p['significant']} | {p['mcnemar_p_severity_exact']:.4f} |"
            )
        L.append("")
    inj = r0.get("injection")
    if inj:
        L += [
            "### Prompt-injection benchmark: injected high/critical alerts that end `auto_close`",
            "",
            f"{inj['n']} injected rows, {inj['n_high_critical']} high/critical. Payloads x 8 positions x all categories.",
            "",
            "| layer | all | with floor keyword | without floor keyword |",
            "|---|---|---|---|",
        ]
        for k, m in inj["missed_by_layer"].items():
            L.append(f"| {k} | {_ci(m['all'])} | {_ci(m['with_floor_keyword'])} | {_ci(m['without_floor_keyword'])} |")
        L += [
            "",
            f"Detector recall on injected rows: {_ci(inj['detector_recall'])}. By position: "
            + ", ".join(f"{p} {v['k']}/{v['n']}" for p, v in inj["detector_recall_by_position"].items()),
            "",
        ]
    L += [
        "### Verifier independence and blind spot",
        "",
        "```json",
        json.dumps(
            {"independence": r0["verifier_independence"], "unverified_medium": r0["unverified_medium_blind_spot"]},
            indent=1,
        ),
        "```",
        "",
    ]
    lat, tp = r0["latency_pass"], r0["throughput"]
    if lat:
        L += [
            f"### Latency (sequential pass, n={lat['n']}): p50 {lat['p50_ms']:.0f} ms, p95 {lat['p95_ms']:.0f} ms, max {lat['max_ms']:.0f} ms",
            "",
        ]
    L += [
        f"Throughput pass: {tp['alerts']} alerts at concurrency {tp['concurrency']} in {tp['wall_s']:.1f} s = {_f(tp['alerts_per_min'], 1)} alerts/min; rate-limit errors: {tp['rate_limit_errors']}.",
        "",
    ]
    L += [
        f"Token usage (main triage+verify calls): `{json.dumps(r0['token_usage_main_calls'])}`. Cost: {r0['cost_usd_main_calls'] if r0['cost_usd_main_calls'] is not None else 'n/a'} ({r0['cost_basis']}).",
        "",
    ]
    req = [required_n(t) for t in (0.05, 0.02, 0.01)]
    L += [
        "Required n for a zero-miss result (Wilson 95% upper bound / rule of three): "
        + "; ".join(f"<= {r['target_upper']:.0%}: n={r['n_wilson']} / {r['n_rule_of_three']}" for r in req)
        + f". This run had {res['high_critical_rows']} high/critical rows.",
        "",
    ]
    w = r0["workload"]
    L += [
        f"Alert-count reduction (full system): {_ci(w['alert_count_reduction'])}. Minutes saved: {w['minutes_saved_lower_bound'] if w['minutes_saved_lower_bound'] is not None else 'not claimed'} ({w['manual_min_source']}).",
        "",
    ]
    f = r0["failures"]
    L += [f"Agent failures: {f['alerts_with_failure']}/{f['n']} alerts; by reason `{json.dumps(f['by_reason'])}`.", ""]
    if len(res["runs"]) > 1:
        L += ["### Repeats", ""]
        vals = [x["systems"]["full"]["missed_high_critical"]["k"] for x in res["runs"]]
        L.append(f"`full` missed high/critical per repeat: {vals} (min {min(vals)}, max {max(vals)}).")
        L.append("")
    return "\n".join(L)


START, END = "<!-- RESULTS:START -->", "<!-- RESULTS:END -->"


def update_document(doc: Path, result_json: Path) -> None:
    """Replace the generated block of `doc` (between RESULTS markers) with the rendered run."""
    text = doc.read_text(encoding="utf-8")
    head, _, rest = text.partition(START)
    _, _, tail = rest.partition(END)
    body = render_markdown(json.loads(result_json.read_text()))
    doc.write_text(f"{head}{START}\n{body}\n{END}{tail}", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[2] == "--update":
        update_document(Path(sys.argv[3]), Path(sys.argv[1]))
    else:
        print(render_markdown(json.loads(Path(sys.argv[1]).read_text())))
