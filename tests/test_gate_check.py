"""The gate must fail closed: forged, unchecked or TODO sign-off lines and fake live results must not open it."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("gate_check", Path(__file__).parents[1] / "scripts" / "gate_check.py")
assert SPEC and SPEC.loader
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "results").mkdir()
    (tmp_path / "README.md").write_text("table filled by eval.report")
    monkeypatch.setattr(gate, "ROOT", tmp_path)
    return tmp_path


def test_signoff_requires_checked_box_name_and_no_todo(root: Path) -> None:
    (root / "HUMAN_TODO.md").write_text(
        "- [ ] SIGNOFF A: Alice, 2026-01-01\n"
        "- [x] SIGNOFF B: TODO(human)\n"
        "- [x] SIGNOFF C:\n"
        "SIGNOFF D: Dana, 2026-01-01\n"
        "- [x] SIGNOFF E: Eve Example, 2026-12-06\n"
    )
    assert list(gate.signoffs()) == ["E"]
    assert gate.need_signoff("A")[0] is False and gate.need_signoff("E")[0] is True


def _res(root: Path, name: str, **kw: object) -> None:
    (root / "results" / name).write_text(
        json.dumps({"mode": "live", "valid": True, "runs": [{"failures": {"rate": 0.0}}], **kw})
    )


def test_live_evaluation_needs_two_valid_live_models(root: Path) -> None:
    assert gate.live_evaluation()[0] is False
    _res(root, "a.json", model="m1")
    assert gate.live_evaluation()[0] is False
    (root / "results" / "mock.json").write_text(json.dumps({"mode": "mock", "valid": True, "model": "mock"}))
    (root / "results" / "bad.json").write_text(json.dumps({"mode": "live", "valid": False, "model": "m3"}))
    (root / "results" / "flaky.json").write_text(
        json.dumps({"mode": "live", "valid": True, "model": "m4", "runs": [{"failures": {"rate": 0.05}}]})
    )
    assert gate.live_evaluation()[0] is False
    _res(root, "b.json", model="m2")
    assert gate.live_evaluation()[0] is True


def test_pending_readme_blocks_even_with_results(root: Path) -> None:
    _res(root, "a.json", model="m1")
    _res(root, "b.json", model="m2")
    (root / "README.md").write_text("**PENDING LIVE RUN.**")
    assert gate.live_evaluation()[0] is False


def test_shadow_report_thresholds(root: Path) -> None:
    (root / "HUMAN_TODO.md").write_text("- [x] SIGNOFF SHADOW_COMPARISON_REVIEWED: Eve, 2026-12-06\n")
    rep = root / "results" / "shadow-report.json"
    assert gate.shadow(200)[0] is False  # missing
    rep.write_text(json.dumps({"n_compared": 50, "model_closed_analyst_escalated": 0}))
    assert gate.shadow(200)[0] is False  # too few
    rep.write_text(json.dumps({"n_compared": 500, "model_closed_analyst_escalated": 1}))
    assert gate.shadow(200)[0] is False  # a missed alert
    rep.write_text(json.dumps({"n_compared": 500, "model_closed_analyst_escalated": 0}))
    assert gate.shadow(200)[0] is True


def test_the_real_repo_gate_is_closed_without_evidence() -> None:
    import subprocess
    import sys

    p = subprocess.run(
        [sys.executable, "scripts/gate_check.py", "--skip-tests"],
        cwd=Path(__file__).parents[1],
        capture_output=True,
        text=True,
    )
    assert p.returncode == 1 and "GATE CLOSED" in p.stdout
