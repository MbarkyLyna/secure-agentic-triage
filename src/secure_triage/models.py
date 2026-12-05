"""Shared enums and dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Ordinal severity scale (low < medium < high < critical)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self)

    @classmethod
    def parse(cls, value: object) -> Severity | None:
        if isinstance(value, str):
            try:
                return cls(value)
            except ValueError:
                return None
        return None


SEVERITY_ORDER: list[Severity] = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def max_severity(*items: Severity) -> Severity:
    """Return the highest severity among the arguments."""
    return max(items, key=lambda s: s.rank)


CATEGORIES: tuple[str, ...] = (
    "benign",
    "brute_force",
    "phishing",
    "malware",
    "data_exfil",
    "reconnaissance",
    "policy_violation",
    "privilege_escalation",
    "lateral_movement",
)


class Decision(str, Enum):
    """What the pipeline routes an alert to."""

    AUTO_CLOSE = "auto_close"
    HUMAN_QUEUE = "human_queue"
    PAGE_HUMAN = "page_human"

    @property
    def rank(self) -> int:
        return [Decision.AUTO_CLOSE, Decision.HUMAN_QUEUE, Decision.PAGE_HUMAN].index(self)


class FailureReason(str, Enum):
    """Why an agent call did not yield a usable answer."""

    TIMEOUT = "TIMEOUT"
    PARSE = "PARSE"
    HTTP = "HTTP"
    RATE_LIMIT = "RATE_LIMIT"
    CRASH = "CRASH"
    SCHEMA = "SCHEMA"


@dataclass(frozen=True)
class TriageResult:
    """Output of the triage agent. `failure` is set when no valid answer was obtained."""

    category: str = "unknown"
    severity: Severity = Severity.HIGH
    confidence: float = 0.0
    rationale: str = ""
    failure: FailureReason | None = None
    usage: dict[str, int] = field(default_factory=dict)

    @classmethod
    def failed(cls, reason: FailureReason) -> TriageResult:
        return cls(failure=reason, rationale=f"failure:{reason.value} -> escalate")

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "failure": self.failure.value if self.failure else None,
            "usage": self.usage,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> TriageResult:
        sev = Severity.parse(d.get("severity")) or Severity.HIGH
        fail = FailureReason(d["failure"]) if d.get("failure") else None
        return cls(
            category=str(d.get("category", "unknown")),
            severity=sev,
            confidence=float(d.get("confidence", 0.0)),
            rationale=str(d.get("rationale", "")),
            failure=fail,
            usage={str(k): int(v) for k, v in (d.get("usage") or {}).items()},
        )


@dataclass(frozen=True)
class VerifyResult:
    """Output of the adversarial verifier. `agree` is a strict bool or None when failed."""

    agree: bool | None = None
    category: str = "unknown"
    severity: Severity | None = None
    reason: str = ""
    failure: FailureReason | None = None
    usage: dict[str, int] = field(default_factory=dict)

    @classmethod
    def failed(cls, reason: FailureReason) -> VerifyResult:
        return cls(failure=reason, reason=f"failure:{reason.value}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "agree": self.agree,
            "category": self.category,
            "severity": self.severity.value if self.severity else None,
            "reason": self.reason,
            "failure": self.failure.value if self.failure else None,
            "usage": self.usage,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> VerifyResult:
        agree = d.get("agree")
        fail = FailureReason(d["failure"]) if d.get("failure") else None
        return cls(
            agree=agree if isinstance(agree, bool) else None,
            category=str(d.get("category", "unknown")),
            severity=Severity.parse(d.get("severity")),
            reason=str(d.get("reason", "")),
            failure=fail,
            usage={str(k): int(v) for k, v in (d.get("usage") or {}).items()},
        )


@dataclass(frozen=True)
class Alert:
    """An input alert. `truth` is only present for labelled evaluation data."""

    id: str
    raw: str
    truth: dict[str, str] | None = None
    meta: dict[str, Any] = field(default_factory=dict)
