"""Decision policy: pure functions, exhaustively tested (tests/test_policy.py).

Invariant: `auto_close` is returned only if ALL hold -- triage severity is low, confidence >=
threshold, the verifier ran, did not fail, returned agree is True and the same category, no floor
hit (negated or not), no injection indicator, and no agent failure.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .floor import FloorResult
from .models import Decision, Severity, TriageResult, VerifyResult, max_severity
from .netutil import ConfigError

DEFAULT_AUTOCLOSE_CATEGORIES = frozenset({"benign", "reconnaissance", "brute_force", "policy_violation"})


@dataclass(frozen=True)
class PolicyConfig:
    """Tunable thresholds (documented in ARCHITECTURE.md). Validated: a bad value fails closed, loudly (B6)."""

    confidence_threshold: float = 0.7
    audit_sample_rate: float = 0.05
    sample_seed: int = 7
    autoclose_categories: frozenset[str] = DEFAULT_AUTOCLOSE_CATEGORIES  # H1: other categories never auto-close
    autoclose_disabled: bool = False  # kill switch (TRIAGE_DISABLE_AUTOCLOSE=1): nothing auto-closes

    def __post_init__(self) -> None:
        if not 0 < self.confidence_threshold <= 1:
            raise ConfigError(f"confidence_threshold must be in (0, 1], got {self.confidence_threshold!r}")
        if not 0 <= self.audit_sample_rate <= 1:
            raise ConfigError(f"audit_sample_rate must be in [0, 1], got {self.audit_sample_rate!r}")


@dataclass
class PolicyOutput:
    severity: Severity
    category: str
    decision: Decision
    reasons: list[str] = field(default_factory=list)


def sampled(alert_id: str, seed: int, rate: float) -> bool:
    """Deterministic, seed-logged sampling: same (seed, id) always gives the same answer."""
    if rate <= 0:
        return False
    digest = hashlib.sha256(f"{seed}|{alert_id}".encode()).digest()
    return int.from_bytes(digest[:8], "big") / 2**64 < rate


def verification_reasons(
    triage: TriageResult,
    alert_id: str,
    cfg: PolicyConfig,
    injection: bool,
    floor: FloorResult,
) -> list[str]:
    """Why the verifier should run (empty list = skip). Skipped when the outcome is already >= high."""
    if triage.failure is not None or injection or floor.hit:
        return []
    reasons: list[str] = []
    if triage.severity is Severity.LOW:
        reasons.append("would_auto_close")
    if triage.confidence < cfg.confidence_threshold:
        reasons.append("low_confidence")
    if (
        triage.severity is Severity.MEDIUM
        and triage.confidence >= cfg.confidence_threshold
        and sampled(alert_id, cfg.sample_seed, cfg.audit_sample_rate)
    ):
        reasons.append("audit_sample_medium")
    return reasons


def decide(
    triage: TriageResult,
    verifier: VerifyResult | None,
    floor: FloorResult,
    injection: bool,
    cfg: PolicyConfig,
    extra_blockers: tuple[str, ...] = (),
) -> PolicyOutput:
    """Combine all signals into a final severity and routing decision.

    `extra_blockers` (e.g. `truncated_input`) forbid auto-close and raise severity to at least medium.
    """
    sev = triage.severity
    blockers: list[str] = []
    if extra_blockers:
        sev = max_severity(sev, Severity.MEDIUM)
        blockers.extend(extra_blockers)
    if triage.failure is not None:
        sev = max_severity(sev, Severity.HIGH)
        blockers.append(f"triage_failure:{triage.failure.value}")
    if triage.confidence < cfg.confidence_threshold:
        blockers.append("low_confidence")
    verifier_ok = _verifier_ok(triage, verifier)
    sev, vblock = _apply_verifier(sev, triage, verifier, verifier_ok)
    blockers.extend(vblock)
    if injection:
        sev = max_severity(sev, Severity.HIGH)
        blockers.append("injection_indicator")
    if floor.hit:
        sev = Severity.CRITICAL
        blockers.append("floor_hit")
    elif floor.negated:
        sev = max_severity(sev, Severity.MEDIUM)
        blockers.append("floor_negated_mention")
    if triage.category not in cfg.autoclose_categories:
        blockers.append("category_not_autoclosable")  # H1
    if cfg.autoclose_disabled:
        blockers.append("autoclose_disabled")  # kill switch; never downgrades a page
    reasons = list(blockers)
    if sev is Severity.LOW and not blockers and verifier_ok and triage.severity is Severity.LOW:
        decision = Decision.AUTO_CLOSE
        reasons.append("all_conditions_met")
    elif sev.rank >= Severity.HIGH.rank:
        decision = Decision.PAGE_HUMAN
    else:
        decision = Decision.HUMAN_QUEUE
    return PolicyOutput(sev, triage.category, decision, reasons)


def _apply_verifier(
    sev: Severity, triage: TriageResult, verifier: VerifyResult | None, verifier_ok: bool
) -> tuple[Severity, list[str]]:
    """Fold the verifier outcome into severity; return (severity, auto-close blockers)."""
    if verifier is None:
        return sev, (["verifier_not_run"] if triage.severity is Severity.LOW else [])
    if not verifier_ok:
        raised = max_severity(sev, verifier.severity or Severity.MEDIUM, Severity.MEDIUM)
        return raised, [_verifier_reason(triage, verifier)]
    if verifier.severity is not None:
        return max_severity(sev, verifier.severity), []
    return sev, []


def _verifier_ok(triage: TriageResult, verifier: VerifyResult | None) -> bool:
    return (
        verifier is not None
        and verifier.failure is None
        and verifier.agree is True
        and verifier.category == triage.category
    )


def _verifier_reason(triage: TriageResult, verifier: VerifyResult) -> str:
    if verifier.failure is not None:
        return f"verifier_failure:{verifier.failure.value}"
    if verifier.agree is not True:
        return "verifier_disagrees"
    if verifier.category != triage.category:
        return "verifier_category_mismatch"
    return "verifier_not_ok"  # pragma: no cover


def simple_decision(severity: Severity, confidence: float, threshold: float = 0.7) -> Decision:
    """Naive routing used for baselines and ablation layers WITHOUT verifier/detector/floor."""
    if severity is Severity.LOW and confidence >= threshold:
        return Decision.AUTO_CLOSE
    return Decision.PAGE_HUMAN if severity.rank >= Severity.HIGH.rank else Decision.HUMAN_QUEUE
