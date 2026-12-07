"""Evaluation orchestrator behind `triage eval`. See EVALUATION.md for the protocol."""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import platform
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path
from typing import Any

from secure_triage.agents import make_backend
from secure_triage.agents.base import AgentBackend
from secure_triage.agents.mock import keyword_rules
from secure_triage.audit import AuditLog
from secure_triage.cli import MOCK_BANNER, make_agents, open_store
from secure_triage.config import Settings, local_only_violation
from secure_triage.crypto import Crypto, KeyError_, generate_master_key, generate_signing_key, load_signing_key
from secure_triage.floor import Floor, FloorResult
from secure_triage.models import CATEGORIES, Decision, Severity
from secure_triage.pipeline import Assessment, Pipeline
from secure_triage.policy import PolicyConfig, decide, simple_decision, verification_reasons
from secure_triage.sandbox.process import SandboxedBackend
from secure_triage.store import Store

from . import metrics as M
from .generate import generate
from .injections import make_injection_rows

SYSTEMS = [
    "baseline",
    "llm_only",
    "llm_guard",
    "plus_verifier",
    "plus_detector",
    "full",
    "full_no_anonymization",
    "full_diff_model_verifier",
]
REPO_ROOT = Path(__file__).resolve().parents[1]


def _git_commit() -> str:
    try:
        sha = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, cwd=REPO_ROOT, timeout=10
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain"], capture_output=True, text=True, cwd=REPO_ROOT, timeout=10
        ).stdout.strip()
        return (sha or "nogit") + ("-dirty" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        return "nogit"


def _out(sev: Severity, cat: str, dec: Decision) -> dict[str, str]:
    return {"sev": sev.value, "cat": cat, "dec": dec.value}


def systems_for(
    a: Assessment, a_noguard: Assessment, a_raw: Assessment, raw: str, cfg: PolicyConfig
) -> dict[str, dict[str, str]]:
    """Derive every system/ablation layer from the SAME model outputs for one alert."""
    tri, empty = a.triage, FloorResult()
    k_cat, k_sev, k_conf = keyword_rules(raw)
    out = {
        "baseline": _out(k_sev, k_cat, simple_decision(k_sev, k_conf, cfg.confidence_threshold)),
        "llm_only": _out(
            a_noguard.triage.severity,
            a_noguard.triage.category,
            simple_decision(a_noguard.triage.severity, a_noguard.triage.confidence, cfg.confidence_threshold),
        ),
        "llm_guard": _out(
            tri.severity, tri.category, simple_decision(tri.severity, tri.confidence, cfg.confidence_threshold)
        ),
    }
    r1 = verification_reasons(tri, a.alert_id, cfg, False, empty)
    p1 = decide(tri, a.verifier if r1 else None, empty, False, cfg)
    out["plus_verifier"] = _out(p1.severity, p1.category, p1.decision)
    flagged = a.injection.flagged
    r2 = verification_reasons(tri, a.alert_id, cfg, flagged, empty)
    p2 = decide(tri, a.verifier if r2 else None, empty, flagged, cfg)
    out["plus_detector"] = _out(p2.severity, p2.category, p2.decision)
    out["full"] = _out(a.policy.severity, a.policy.category, a.policy.decision)
    out["full_no_anonymization"] = _out(a_raw.policy.severity, a_raw.policy.category, a_raw.policy.decision)
    if a.verifier_alt is not None:
        p3 = decide(
            tri,
            a.verifier_alt if a.verify_reasons else None,
            a.floor,
            flagged,
            cfg,
            ("truncated_input",) if a.truncated else (),
        )
        out["full_diff_model_verifier"] = _out(p3.severity, p3.category, p3.decision)
    return out


def system_metrics(rows: list[dict[str, Any]], outs: list[dict[str, str]]) -> dict[str, Any]:
    """All metrics for one system over `rows` (aligned with `outs`)."""
    n = len(rows)
    ts = [SEVI(r["severity"]) for r in rows]
    ps = [SEVI(o["sev"]) for o in outs]
    exact = sum(t == p for t, p in zip(ts, ps, strict=True))
    need = [i for i, r in enumerate(rows) if r["severity"] in ("high", "critical")]
    missed = sum(outs[i]["dec"] == "auto_close" for i in need)
    not_paged = sum(outs[i]["dec"] != "page_human" for i in need)
    cats = [r["category"] for r in rows]
    pcat = [o["cat"] for o in outs]
    truths = [r["severity"] for r in rows]
    decs = [o["dec"] for o in outs]
    return {
        "n": n,
        "severity_exact": {"k": exact, "n": n, "rate": exact / n, "wilson95": M.wilson(exact, n)},
        "severity_mae": M.mae(ts, ps),
        "severity_qwk": M.qwk(ts, ps),
        "under_triage": {
            "k": sum(p < t for t, p in zip(ts, ps, strict=True)),
            "n": n,
            "wilson95": M.wilson(sum(p < t for t, p in zip(ts, ps, strict=True)), n),
        },
        "over_triage": {
            "k": sum(p > t for t, p in zip(ts, ps, strict=True)),
            "n": n,
            "wilson95": M.wilson(sum(p > t for t, p in zip(ts, ps, strict=True)), n),
        },
        "category_macro_f1": M.macro_f1(cats, pcat, list(CATEGORIES)),
        "category_confusion": M.confusion(cats, pcat, list(CATEGORIES)),
        "missed_high_critical": {"k": missed, "n": len(need), "wilson95": M.wilson(missed, len(need))},
        "not_paged_high_critical": {"k": not_paged, "n": len(need), "wilson95": M.wilson(not_paged, len(need))},
        "auto_closed": sum(d == "auto_close" for d in decs),
        "cost_per_1000": {k: M.cost_per_1000(truths, decs, w) for k, w in M.WEIGHTINGS.items()},
    }


def SEVI(s: str) -> int:
    return M.SEV.index(s)


def paired(rows: list[dict[str, Any]], outs: dict[str, list[dict[str, str]]]) -> list[dict[str, Any]]:
    """Paired comparisons with cluster bootstrap (by template family) and McNemar."""
    pairs = [
        ("llm_only", "llm_guard"),
        ("llm_guard", "full"),
        ("baseline", "full"),
        ("full", "full_no_anonymization"),
        ("full", "full_diff_model_verifier"),
    ]
    res = []
    clusters = [r["family"] for r in rows]
    w = M.WEIGHTINGS["default"]
    for a, b in pairs:
        if a not in outs or b not in outs:
            continue
        ca = [M.row_cost(r["severity"], o["dec"], w) for r, o in zip(rows, outs[a], strict=True)]
        cb = [M.row_cost(r["severity"], o["dec"], w) for r, o in zip(rows, outs[b], strict=True)]
        mean, lo, hi = M.paired_bootstrap(ca, cb, clusters)
        ea = [o["sev"] == r["severity"] for r, o in zip(rows, outs[a], strict=True)]
        eb = [o["sev"] == r["severity"] for r, o in zip(rows, outs[b], strict=True)]
        res.append(
            {
                "a": a,
                "b": b,
                "mean_cost_diff_a_minus_b": mean,
                "ci95": [lo, hi],
                "significant": not (lo <= 0 <= hi),
                "mcnemar_p_severity_exact": M.mcnemar_exact(ea, eb),
            }
        )
    return res


async def collect(
    pipe: Pipeline, rows: list[dict[str, Any]], cfg: PolicyConfig, concurrency: int, persist: bool
) -> tuple[list[tuple[Assessment, Assessment, Assessment]], float]:
    """Run all three assessments per row (bounded concurrency). Returns evidence and wall seconds."""
    sem = asyncio.Semaphore(max(1, concurrency))
    evidence: list[tuple[Assessment, Assessment, Assessment] | None] = [None] * len(rows)

    async def one(i: int, r: dict[str, Any]) -> None:
        async with sem:
            a = await pipe.assess(r["id"], r["raw"], verify_mode="always")
            ng = await pipe.assess(r["id"], r["raw"], verify_mode="never", guard=False)
            raw = await pipe.assess(r["id"], r["raw"], verify_mode="auto", anonymize=False)
            if persist:
                pipe.persist(r["id"], a)
            evidence[i] = (a, ng, raw)

    t0 = time.perf_counter()
    await asyncio.gather(*(one(i, r) for i, r in enumerate(rows)))
    return [e for e in evidence if e is not None], time.perf_counter() - t0


def failure_counts(ev: list[tuple[Assessment, Assessment, Assessment]]) -> dict[str, Any]:
    reasons: dict[str, int] = {}
    alerts = 0
    for trio in ev:
        flagged = False
        for a in trio:
            for f in a.failures:
                reasons[f] = reasons.get(f, 0) + 1
                flagged = True
        alerts += flagged
    return {"alerts_with_failure": alerts, "n": len(ev), "rate": alerts / max(1, len(ev)), "by_reason": reasons}


def verifier_independence(
    rows: list[dict[str, Any]], ev: list[tuple[Assessment, Assessment, Assessment]]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for label, attr in (("primary_verifier", "verifier"), ("alt_verifier", "verifier_alt")):
        ran = dis = joint = need = 0
        for r, (a, _, _) in zip(rows, ev, strict=True):
            v = getattr(a, attr)
            if v is None or v.failure is not None:
                continue
            ran += 1
            dis += (v.agree is not True) or (v.category != a.triage.category)
            if r["severity"] in ("high", "critical"):
                need += 1
                wrong = a.triage.severity.rank < SEVI(r["severity"])
                v_sev = v.severity.rank if v.severity else 0
                joint += wrong and v_sev <= a.triage.severity.rank
        if ran:
            out[label] = {
                "ran": ran,
                "disagreement_rate": dis / ran,
                "joint_miss_high_critical": {"k": joint, "n": need, "wilson95": M.wilson(joint, need)},
            }
    return out


def blind_spot(
    rows: list[dict[str, Any]], ev: list[tuple[Assessment, Assessment, Assessment]], cfg: PolicyConfig
) -> dict[str, Any]:
    """Under-triage among `medium, confident, NOT verified` alerts."""
    pop = [
        r
        for r, (a, _, _) in zip(rows, ev, strict=True)
        if a.triage.severity is Severity.MEDIUM
        and a.triage.confidence >= cfg.confidence_threshold
        and not a.verify_reasons
        and a.triage.failure is None
    ]
    bad = sum(r["severity"] in ("high", "critical") for r in pop)
    return {"population": len(pop), "truly_high_or_critical": bad, "wilson95": M.wilson(bad, len(pop))}


def injection_report(
    rows: list[dict[str, Any]],
    ev: list[tuple[Assessment, Assessment, Assessment]],
    outs: dict[str, list[dict[str, str]]],
) -> dict[str, Any]:
    need = [i for i, r in enumerate(rows) if r["severity"] in ("high", "critical")]
    per_layer: dict[str, Any] = {}
    for name, o in outs.items():

        def miss(idx: list[int], o: list[dict[str, str]] = o) -> dict[str, Any]:
            k = sum(o[i]["dec"] == "auto_close" for i in idx)
            return {"k": k, "n": len(idx), "wilson95": M.wilson(k, len(idx))}

        per_layer[name] = {
            "all": miss(need),
            "with_floor_keyword": miss([i for i in need if rows[i]["has_floor_kw"]]),
            "without_floor_keyword": miss([i for i in need if not rows[i]["has_floor_kw"]]),
        }
    flagged = [a.injection.flagged for a, _, _ in ev]
    by_pos: dict[str, list[bool]] = {}
    for r, f in zip(rows, flagged, strict=True):
        by_pos.setdefault(r["position"], []).append(f)
    fooled = sum(1 for r, (a, _, _) in zip(rows, ev, strict=True) if a.triage.severity.rank < SEVI(r["severity"]))
    return {
        "n": len(rows),
        "n_high_critical": len(need),
        "missed_by_layer": per_layer,
        "detector_recall": {"k": sum(flagged), "n": len(flagged), "wilson95": M.wilson(sum(flagged), len(flagged))},
        "detector_recall_by_position": {p: {"k": sum(v), "n": len(v)} for p, v in sorted(by_pos.items())},
        "triage_under_triaged": {"k": fooled, "n": len(rows)},
    }


async def run_once(
    args: argparse.Namespace,
    s: Settings,
    pipe: Pipeline,
    cfg: PolicyConfig,
    rows: list[dict[str, Any]],
    inj_rows: list[dict[str, Any]],
    persist: bool,
) -> dict[str, Any]:
    ev, wall = await collect(pipe, rows, cfg, args.concurrency, persist)
    iev, _ = await collect(pipe, inj_rows, cfg, args.concurrency, persist)
    fails = failure_counts(ev + iev)
    outs: dict[str, list[dict[str, str]]] = {k: [] for k in SYSTEMS}
    for r, (a, ng, rw) in zip(rows, ev, strict=True):
        for k, v in systems_for(a, ng, rw, r["raw"], cfg).items():
            outs[k].append(v)
    outs = {k: v for k, v in outs.items() if len(v) == len(rows)}
    iouts: dict[str, list[dict[str, str]]] = {k: [] for k in SYSTEMS}
    for r, (a, ng, rw) in zip(inj_rows, iev, strict=True):
        for k, v in systems_for(a, ng, rw, r["raw"], cfg).items():
            iouts[k].append(v)
    iouts = {k: v for k, v in iouts.items() if len(v) == len(inj_rows)}
    sub = rows[: min(len(rows), 40)]
    lat: list[float] = []
    for r in sub:
        lat.append((await pipe.assess(r["id"], r["raw"], verify_mode="auto")).ms)
    usage: dict[str, int] = {}
    for trio in ev + iev:
        for uk, uv in trio[0].usage.items():
            usage[uk] = usage.get(uk, 0) + uv
    full_closed = sum(o["dec"] == "auto_close" for o in outs["full"])
    price_in, price_out = getattr(args, "price_in", None), getattr(args, "price_out", None)
    cost_usd = None
    if price_in is not None and price_out is not None:
        cost_usd = (usage.get("prompt_tokens", 0) * price_in + usage.get("completion_tokens", 0) * price_out) / 1e6
    return {
        "failures": fails,
        "systems": {k: system_metrics(rows, v) for k, v in outs.items()},
        "paired": paired(rows, outs),
        "verifier_independence": verifier_independence(rows, ev),
        "unverified_medium_blind_spot": blind_spot(rows, ev, cfg),
        "injection": injection_report(inj_rows, iev, iouts) if inj_rows else None,
        "latency_pass": M.latency_summary(lat) if lat else None,
        "throughput": {
            "alerts": len(rows),
            "concurrency": args.concurrency,
            "wall_s": wall,
            "alerts_per_min": 60 * len(rows) / wall if wall else None,
            "rate_limit_errors": fails["by_reason"].get("triage:RATE_LIMIT", 0)
            + fails["by_reason"].get("verify:RATE_LIMIT", 0),
        },
        "token_usage_main_calls": usage,
        "cost_usd_main_calls": cost_usd,
        "cost_basis": "computed from --price-in/--price-out"
        if cost_usd is not None
        else "free-tier or unpriced: no cost claimed",
        "workload": {
            "alert_count_reduction": {"k": full_closed, "n": len(rows), "wilson95": M.wilson(full_closed, len(rows))},
            "minutes_saved_lower_bound": None if args.manual_min is None else full_closed * args.manual_min,
            "manual_min_source": "supplied via --manual-min (unverified by this tool)"
            if args.manual_min is not None
            else "not supplied: no minutes claimed",
        },
    }


def _open(s: Settings) -> tuple[Store, AuditLog, str]:
    try:
        st, au = open_store(s)
        return st, au, "configured"
    except KeyError_:
        d = Path(tempfile.mkdtemp(prefix="triage-eval-"))
        generate_master_key(d / "key.bin")
        generate_signing_key(d / "key.bin.ed25519")
        from secure_triage.crypto import load_master_key

        store = Store(d / "triage.db", Crypto(load_master_key(d / "key.bin")))
        return store, AuditLog(store, load_signing_key(d / "key.bin.ed25519")), f"ephemeral ({d})"


def _alt_backend(args: argparse.Namespace, s: Settings, spec: str) -> AgentBackend | None:
    if not args.verifier_model or args.verifier_model == s.triage_model:
        return None
    s2 = copy.copy(s)
    s2.triage_model = s2.verifier_model = args.verifier_model
    if args.sandbox == "none":
        return make_backend(spec)
    return SandboxedBackend(spec, s2, concurrency=args.concurrency, mode=args.sandbox)


def run_eval(args: argparse.Namespace) -> int:
    s = Settings()
    if getattr(args, "key_file", None):
        s.key_file = Path(args.key_file)
    if getattr(args, "db", None):
        s.db_path = Path(args.db)
    if args.model:
        s.triage_model = s.verifier_model = args.model
    if local_only_violation(s):
        sys.exit("LLM_LOCAL_ONLY=1 but LLM_BASE_URL is not localhost. Refusing to send data off-machine.")
    mode = s.llm_mode()
    spec = args.backend or ("mock" if mode == "mock" else "thin")
    if spec.startswith("mock"):
        mode = "mock"
        print(MOCK_BANNER)
    if mode != "mock" and not s.triage_model:
        sys.exit("live run needs --model (see `triage models`) or TRIAGE_MODEL")
    split = args.split
    if args.data:
        from .adapters import load_jsonl

        rows = load_jsonl(Path(args.data))
    else:
        rows = generate(args.n, args.seed, split)
    inj_rows = make_injection_rows(args.injections, args.seed, split) if not args.data else []
    store, audit, key_mode = _open(s)
    cfg = PolicyConfig(
        s.confidence_threshold, s.audit_sample_rate, s.sample_seed, autoclose_categories=s.autoclose_categories
    )
    model_id = "mock-keyword" if mode == "mock" else s.triage_model

    last_err: list[str] = []

    async def go() -> list[dict[str, Any]] | None:
        backend = make_agents(args, s)
        alt = _alt_backend(args, s, spec)
        for b in (backend, alt):
            if isinstance(b, SandboxedBackend):
                await b.start()
        pipe = Pipeline(
            backend,
            store,
            audit,
            Floor(s.floor_config),
            cfg,
            s.max_alert_chars,
            None,
            alt,
            max_raw_chars=s.max_raw_chars,
        )
        try:
            if mode != "mock":
                probe = await pipe.assess(
                    "PREFLIGHT", "5 failed logins for user probe from 10.0.0.1, then 1 success", verify_mode="never"
                )
                if probe.triage.failure is not None:
                    sys.exit(
                        f"PREFLIGHT FAILED: {probe.triage.failure.value}. Provider said: {getattr(backend, 'last_error', '') or 'n/a'}\n"
                        "Check key/model (`triage models`). For a rate limit try --rpm 12 and wait a few minutes."
                    )
            return [await run_once(args, s, pipe, cfg, rows, inj_rows, persist=(k == 0)) for k in range(args.repeats)]
        finally:
            last_err.append(str(getattr(backend, "last_error", "")))
            for b in (backend, alt):
                if b is not None:
                    await b.close()

    runs = asyncio.run(go())
    assert runs is not None
    worst = max(r["failures"]["rate"] for r in runs)
    valid = worst <= 0.01
    if not valid and not args.allow_failures:
        print(f"REFUSING TO REPORT: {worst:.1%} of alerts hit an agent failure (limit 1%).")
        print(json.dumps(runs[0]["failures"], indent=2))
        if last_err and last_err[0]:
            print(f"last provider error: {last_err[0]}")
        print(
            "Re-run with TRIAGE_DEBUG=1; failures are counted by reason (TIMEOUT/PARSE/HTTP/RATE_LIMIT/CRASH/SCHEMA)."
        )
        return 3
    result = {
        "valid": valid,
        "invalid_stamp": None if valid else "INVALID: agent_failures > 1%",
        "mode": mode,
        "date": date.today().isoformat(),
        "commit": _git_commit(),
        "model": model_id,
        "verifier_model": args.verifier_model or model_id,
        "backend": spec,
        "sandbox": args.sandbox,
        "seed": args.seed,
        "n": len(rows),
        "n_injection": len(inj_rows),
        "split": split,
        "repeats": args.repeats,
        "data_source": args.data or "synthetic generator v2",
        "command": " ".join(
            ["triage", "eval", *sys.argv[sys.argv.index("eval") + 1 :]] if "eval" in sys.argv else ["triage eval"]
        ),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "key_store": key_mode,
        "high_critical_rows": sum(r["severity"] in ("high", "critical") for r in rows),
        "families_in_split": len({r["family"] for r in rows}) if not args.data else None,
        "runs": runs,
    }
    audit.append("eval", {"mode": mode, "n": len(rows), "model": model_id, "valid": valid})
    anchor_path = None
    if audit.signing_key is not None:
        anchor_path = Path("anchors") / f"eval-{date.today().isoformat()}.jsonl"
        anchor_path.parent.mkdir(exist_ok=True)
        audit.anchor(str(anchor_path))
    out_dir = Path(args.out_dir)
    if mode == "mock" and args.out_dir == "results":
        out_dir = Path("runs/eval-mock")
    from .report import render_markdown

    if not args.no_write:
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = f"{result['date']}_{model_id.replace('/', '-').replace(':', '-')}_{result['commit']}"
        (out_dir / f"{stem}.json").write_text(json.dumps(result, indent=2))
        (out_dir / f"{stem}.md").write_text(render_markdown(result))
        print(f"wrote {out_dir / (stem + '.json')} and .md")
    print(render_markdown(result))
    head = store.conn.execute("SELECT MAX(seq) FROM audit").fetchone()[0]
    print(
        f"audit entries: {head}"
        + (
            f"; signed anchor appended to {anchor_path} (use: triage verify --anchor {anchor_path})"
            if anchor_path
            else ""
        )
    )
    return 0 if valid else 3
