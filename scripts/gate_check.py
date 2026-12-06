#!/usr/bin/env python3
"""Production gate (see docs/PRODUCTION_GATE.md). Exits non-zero unless EVERY item holds.

Checked by code where possible; human decisions are read from explicit sign-off lines in HUMAN_TODO.md:
    - [x] SIGNOFF <ID>: <name>, <YYYY-MM-DD>
An unchecked box, a missing line, or a line that still contains TODO does not count.

Usage: python scripts/gate_check.py [--skip-tests] [--min-shadow N]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIGNOFF = re.compile(r"^\s*[-*]\s*\[[xX]\]\s*SIGNOFF\s+([A-Z0-9_]+)\s*:\s*(\S.*)$")
COVERAGE_MIN = 85.0
MIN_SHADOW_ALERTS = 200
MAX_AGENT_FAILURE_RATE = 0.01

# Regression tests that must exist for each VERIFIED defect (they are executed by the full test run).
REGRESSION_TESTS = {
    "B1": "tests/test_floor_v2.py",
    "B2": "tests/test_perf_redos.py",
    "B3": "tests/test_b7_b3.py",
    "B4": "tests/test_batch_isolation.py",
    "B5": "tests/test_b5_http.py",
    "B6": "tests/test_b6_config.py",
    "B7": "tests/test_b7_b3.py",
}

Result = tuple[bool, str]


def signoffs() -> dict[str, str]:
    path = ROOT / "HUMAN_TODO.md"
    found: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            m = SIGNOFF.match(line)
            if m and "TODO" not in m.group(2).upper():
                found[m.group(1)] = m.group(2).strip()
    return found


def need_signoff(item: str) -> Result:
    who = signoffs().get(item)
    return (
        (True, f"signed off: {who}")
        if who
        else (False, f"missing `- [x] SIGNOFF {item}: <name>, <date>` in HUMAN_TODO.md")
    )


def tests_and_coverage(skip: bool) -> Result:
    if skip:
        return False, "tests not run (--skip-tests): the gate cannot pass without a measured run"
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "cov.json"
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "--cov=secure_triage", f"--cov-report=json:{report}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return False, "test suite failed:\n" + "\n".join(proc.stdout.splitlines()[-8:])
        pct = json.loads(report.read_text())["totals"]["percent_covered"]
    return (pct >= COVERAGE_MIN), f"all tests pass, coverage {pct:.2f} % (need >= {COVERAGE_MIN})"


def regression_tests() -> Result:
    missing = [f"{k}: {v}" for k, v in REGRESSION_TESTS.items() if not (ROOT / v).exists()]
    return (not missing), "B1-B7 regression test files present" if not missing else "missing " + ", ".join(missing)


def file_has(rel: str, needle: str) -> bool:
    p = ROOT / rel
    return p.exists() and needle in p.read_text(encoding="utf-8")


def h2_broker() -> Result:
    ok = file_has("tests/test_h2_broker.py", "test_brokered_worker_env_has_no_key_and_no_url") and file_has(
        "src/secure_triage/sandbox/process.py", "brokered"
    )
    return (
        ok,
        "broker active for thin; test asserts LLM_API_KEY absent from the worker env"
        if ok
        else "H2 broker/test missing",
    )


def h3_purge() -> Result:
    ok = file_has("tests/test_h3_purge_destroys.py", "test_purge_leaves_no_ciphertext_or_wrapped_key_on_disk")
    return ok, "purge byte-scan test present (runs in the suite)" if ok else "H3 purge test missing"


def live_evaluation() -> Result:
    good: dict[str, str] = {}
    for p in sorted((ROOT / "results").glob("*.json")):
        try:
            res = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if not isinstance(res, dict) or res.get("mode") != "live" or res.get("valid") is not True:
            continue
        runs = res.get("runs") or []
        worst = max((r.get("failures", {}).get("rate", 0.0) for r in runs if isinstance(r, dict)), default=0.0)
        if worst <= MAX_AGENT_FAILURE_RATE:
            good[str(res.get("model"))] = p.name
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if "PENDING LIVE RUN" in readme:
        return (
            False,
            "README results table still says PENDING LIVE RUN (fill it with `python -m eval.report`, never by hand)",
        )
    if len(good) < 2:
        return False, f"need valid live results for >= 2 models in results/ (found {sorted(good)})"
    return True, f"valid live results for {sorted(good)}"


def provider_decision() -> Result:
    return need_signoff("LOCAL_ONLY_OR_HOSTED_PROVIDER")


def reveal_access() -> Result:
    ok = file_has("src/secure_triage/reveal.py", "TRIAGE_REVEAL_ALLOWLIST") and file_has(
        "tests/test_prod_controls.py", "test_reveal_allowlist_rules"
    )
    return (
        ok,
        "reveal enforces TRIAGE_REVEAL_ALLOWLIST (OS-account access control, not authentication)"
        if ok
        else "allowlist missing",
    )


def shadow(min_n: int) -> Result:
    rep_path = ROOT / "results" / "shadow-report.json"
    if not rep_path.exists():
        return (
            False,
            "results/shadow-report.json missing (run `triage run` in shadow mode, then `triage shadow-report`)",
        )
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    n = int(rep.get("n_compared", 0))
    missed = int(rep.get("model_closed_analyst_escalated", -1))
    if n < min_n:
        return False, f"shadow comparison covers {n} alerts, need >= {min_n}"
    if missed != 0:
        return False, f"{missed} alerts the model would have auto-closed were escalated by analysts"
    return need_signoff("SHADOW_COMPARISON_REVIEWED")


def kill_switch() -> Result:
    ok = file_has("tests/test_prod_controls.py", "test_kill_switch_forces_no_auto_close_but_never_downgrades_pages")
    return ok, "kill switch tested" if ok else "kill-switch test missing"


HUMAN = {
    "DATA_OWNER_PERMISSION": "written permission from whoever owns the alert data",
    "DPIA_LAWFUL_BASIS_DPA": "DPIA, lawful basis, data-processing agreement, transfer assessment",
    "RETENTION_POLICY": "retention policy for sinks, anchors and backups",
    "REVEAL_GOVERNANCE": "who may run reveal, who reviews reveal events, where anchors are stored",
    "INCIDENT_PROCEDURE": "incident procedure for a missed critical alert",
    "CI_GREEN_MAIN": "CI green on the main branch",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--min-shadow", type=int, default=MIN_SHADOW_ALERTS)
    args = ap.parse_args()
    checks: list[tuple[str, Callable[[], Result]]] = [
        ("1  tests pass, coverage >= 85 %", lambda: tests_and_coverage(args.skip_tests)),
        ("2  B1-B7 regression tests exist", regression_tests),
        ("3  H2 broker (key not in worker env)", h2_broker),
        ("4  H3 purge byte-scan test", h3_purge),
        ("5  live evaluation, >= 2 models, failures <= 1 %", live_evaluation),
        ("6  local-only or signed-off hosted provider", provider_decision),
        ("7  reveal access control", reveal_access),
        ("8  shadow-mode comparison reviewed", lambda: shadow(args.min_shadow)),
        ("9  auto-close kill switch tested", kill_switch),
    ]
    checks += [(f"H  {k}: {v}", lambda k=k: need_signoff(k)) for k, v in HUMAN.items()]  # type: ignore[misc]
    failed = 0
    for name, fn in checks:
        ok, detail = fn()
        failed += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}\n        {detail}")
    print(f"\n{'GATE OPEN' if not failed else f'GATE CLOSED: {failed} item(s) failing'}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
