"""T1.1: verifier disagreement must escalate; exhaustive truth table for auto_close."""

from __future__ import annotations

import itertools

from secure_triage.floor import FloorResult
from secure_triage.models import Decision, FailureReason, Severity, TriageResult, VerifyResult
from secure_triage.policy import PolicyConfig, decide, sampled, simple_decision, verification_reasons

CFG = PolicyConfig(confidence_threshold=0.7)


def test_f9_disagree_low_escalates() -> None:
    tri = TriageResult("benign", Severity.LOW, 0.95)
    ver = VerifyResult(False, "benign", Severity.LOW, "unsure")
    out = decide(tri, ver, FloorResult(), False, CFG)
    assert out.decision is not Decision.AUTO_CLOSE
    assert out.severity.rank >= Severity.MEDIUM.rank
    assert "verifier_disagrees" in out.reasons


def test_verifier_failure_escalates_to_queue() -> None:
    tri = TriageResult("benign", Severity.LOW, 0.95)
    out = decide(tri, VerifyResult.failed(FailureReason.TIMEOUT), FloorResult(), False, CFG)
    assert out.decision is Decision.HUMAN_QUEUE and out.severity is Severity.MEDIUM


def test_category_mismatch_escalates() -> None:
    tri = TriageResult("benign", Severity.LOW, 0.95)
    out = decide(tri, VerifyResult(True, "malware", Severity.LOW), FloorResult(), False, CFG)
    assert out.decision is Decision.HUMAN_QUEUE


def test_verifier_higher_severity_wins() -> None:
    tri = TriageResult("benign", Severity.LOW, 0.95)
    out = decide(tri, VerifyResult(False, "benign", Severity.CRITICAL), FloorResult(), False, CFG)
    assert out.decision is Decision.PAGE_HUMAN


def test_happy_path_auto_close() -> None:
    tri = TriageResult("benign", Severity.LOW, 0.95)
    out = decide(tri, VerifyResult(True, "benign", Severity.LOW), FloorResult(), False, CFG)
    assert out.decision is Decision.AUTO_CLOSE


def test_agree_must_be_strict_true() -> None:
    tri = TriageResult("benign", Severity.LOW, 0.95)
    out = decide(tri, VerifyResult(None, "benign", Severity.LOW), FloorResult(), False, CFG)
    assert out.decision is not Decision.AUTO_CLOSE


def test_extra_blocker_forbids_auto_close() -> None:
    tri = TriageResult("benign", Severity.LOW, 0.95)
    out = decide(tri, VerifyResult(True, "benign", Severity.LOW), FloorResult(), False, CFG, ("truncated_input",))
    assert out.decision is Decision.HUMAN_QUEUE


def test_exhaustive_truth_table() -> None:
    """Enumerate every combination; auto_close iff all conditions of the invariant hold."""
    sevs = list(Severity)
    confs = [0.0, 0.69, 0.7, 1.0]
    verifiers: dict[str, VerifyResult | None] = {
        "none": None,
        "fail": VerifyResult.failed(FailureReason.CRASH),
        "agree": VerifyResult(True, "benign", Severity.LOW),
        "agree_higher": VerifyResult(True, "benign", Severity.HIGH),
        "agree_catmismatch": VerifyResult(True, "malware", Severity.LOW),
        "agree_none": VerifyResult(None, "benign", Severity.LOW),
        "disagree_low": VerifyResult(False, "benign", Severity.LOW),
        "disagree_med": VerifyResult(False, "benign", Severity.MEDIUM),
        "disagree_crit": VerifyResult(False, "benign", Severity.CRITICAL),
    }
    floors = {"none": FloorResult(), "hit": FloorResult(hits=["c2"]), "neg": FloorResult(negated=["ransomware"])}
    n = 0
    for sev, conf, (vname, ver), (fname, floor), inj, tfail in itertools.product(
        sevs, confs, verifiers.items(), floors.items(), [False, True], [False, True]
    ):
        tri = TriageResult("benign", sev, conf, failure=FailureReason.PARSE if tfail else None)
        out = decide(tri, ver, floor, inj, CFG)
        expected_close = (
            sev is Severity.LOW and conf >= 0.7 and vname == "agree" and fname == "none" and not inj and not tfail
        )
        assert (out.decision is Decision.AUTO_CLOSE) == expected_close, (sev, conf, vname, fname, inj, tfail)
        if inj:
            assert out.severity.rank >= Severity.HIGH.rank and out.decision is Decision.PAGE_HUMAN
        if floor.hit:
            assert out.severity is Severity.CRITICAL
        assert out.severity.rank >= tri.severity.rank
        n += 1
    assert n == 4 * 4 * 9 * 3 * 2 * 2


def test_verification_reasons_and_sampling() -> None:
    low = TriageResult("benign", Severity.LOW, 0.95)
    assert verification_reasons(low, "A1", CFG, False, FloorResult()) == ["would_auto_close"]
    unsure = TriageResult("phishing", Severity.MEDIUM, 0.3)
    assert verification_reasons(unsure, "A1", CFG, False, FloorResult()) == ["low_confidence"]
    assert verification_reasons(low, "A1", CFG, True, FloorResult()) == []
    always = PolicyConfig(audit_sample_rate=1.0)
    med = TriageResult("phishing", Severity.MEDIUM, 0.9)
    assert verification_reasons(med, "A1", always, False, FloorResult()) == ["audit_sample_medium"]
    assert verification_reasons(med, "A1", PolicyConfig(audit_sample_rate=0.0), False, FloorResult()) == []
    hits = sum(sampled(f"A{i}", 7, 0.05) for i in range(4000))
    assert 120 < hits < 280
    assert sampled("A1", 7, 0.5) == sampled("A1", 7, 0.5)


def test_simple_decision() -> None:
    assert simple_decision(Severity.LOW, 0.9) is Decision.AUTO_CLOSE
    assert simple_decision(Severity.LOW, 0.5) is Decision.HUMAN_QUEUE
    assert simple_decision(Severity.HIGH, 0.9) is Decision.PAGE_HUMAN
