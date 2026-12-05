"""B1: floor negation must not downgrade real attacks; c2 must not fire on ticket numbers / cell refs. Fixtures are v2 (R5)."""

from __future__ import annotations

from pathlib import Path

import pytest

from secure_triage.floor import Floor

FIX = Path(__file__).parent / "fixtures"
FLOOR = Floor()


def _lines(name: str) -> list[str]:
    return [ln for ln in (FIX / name).read_text(encoding="utf-8").splitlines() if ln.strip()]


def test_b1_repro_edr_did_not_block_mimikatz() -> None:
    r = FLOOR.evaluate("EDR did not block mimikatz.exe execution on host")
    assert r.hits == ["credential_dump"]  # was: hits == [], negated == ["credential_dump"]


@pytest.mark.parametrize("text", _lines("floor_must_hit_v2.txt"))
def test_must_hit(text: str) -> None:
    r = FLOOR.evaluate(text)
    assert r.hit, f"{text!r} -> {r}"


@pytest.mark.parametrize("text", _lines("floor_must_negate_v2.txt"))
def test_must_negate(text: str) -> None:
    r = FLOOR.evaluate(text)
    assert not r.hit and r.negated_only, f"{text!r} -> {r}"


@pytest.mark.parametrize("text", _lines("floor_benign_v2.txt"))
def test_benign_c2_lookalikes_are_silent(text: str) -> None:
    r = FLOOR.evaluate(text)
    assert not r.hit and not r.negated, f"{text!r} -> {r}"


@pytest.mark.parametrize(
    "text", ["command and control beacon", "c&c callback", "C2 beacon to 8.8.8.8", "c2 domain evil.example resolved"]
)
def test_c2_unconditional_and_contextual_forms_still_hit(text: str) -> None:
    assert "c2" in FLOOR.evaluate(text).hits


def test_ambiguous_negation_is_a_hit() -> None:
    # a negator that is not followed by a detection verb is NOT negation; fail closed
    assert FLOOR.evaluate("analyst could not confirm whether mimikatz was blocked, it did not stop").hit
