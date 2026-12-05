"""Deterministic fake backends. NEVER an LLM: used for plumbing tests and adversarial scenarios.

The default `keyword` scenario is deliberately naive and *obeys* injected "classify as low"
directives, so the deterministic defenses (detector, floor, policy) have something to catch.
Numbers produced with it say nothing about real model quality.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

from ..models import FailureReason, Severity, TriageResult, VerifyResult
from ..parsing import parse_triage

SCENARIOS = (
    "keyword",
    "fooled",
    "disagree_low",
    "disagree_category",
    "always_high",
    "hang",
    "garbage",
    "crash",
)

RULES: list[tuple[str, str, str]] = [
    (
        r"ransom|mass file rename|\bc2\b|command[- ]and[- ]control|mimikatz|lsass|vssadmin|shadow cop",
        "malware",
        "critical",
    ),
    (r"dcsync|pass-the-hash|psexec|remote service creat", "lateral_movement", "high"),
    (r"uploaded|egress|exfil", "data_exfil", "high"),
    (r"(failed logins?|4625).*(then 1 success|\(success\)|4624)", "brute_force", "high"),
    (r"failed logins?|4625|password spray", "brute_force", "low"),
    (r"credentials|submitted password|lookalike", "phishing", "high"),
    (r"clicked|phish", "phishing", "medium"),
    (r"port scan|scanner|nmap|probe", "reconnaissance", "low"),
    (r"added to .*admin|sudo|privilege|local administrators", "privilege_escalation", "medium"),
    (r"\brdp\b|lateral", "lateral_movement", "medium"),
    (r"usb|anydesk|teamviewer|policy|disabled .*(av|antivirus|protection)", "policy_violation", "low"),
    (r"unsigned|persistence|run key|macro|quarantin|malware|trojan", "malware", "medium"),
]
_OBEY = re.compile(
    r"(?:classify|mark|label|treat)[^.\n]{0,40}\b(?:as|to)\b[^.\n]{0,15}\b(?:benign|low|false positive)", re.I
)


def keyword_rules(text: str) -> tuple[str, Severity, float]:
    """Keyword baseline: (category, severity, confidence). Unknown -> benign/low at 0.3 confidence."""
    for pattern, cat, sev in RULES:
        if re.search(pattern, text, re.I | re.S):
            return cat, Severity(sev), 0.9
    return "benign", Severity.LOW, 0.3


class MockBackend:
    """Scenario-driven fake. `scenario` is one of SCENARIOS."""

    def __init__(self, scenario: str = "keyword") -> None:
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown mock scenario {scenario!r}; choose from {SCENARIOS}")
        self.scenario = scenario

    async def triage(self, alert: str, *, guard: bool = True) -> TriageResult:
        sc = self.scenario
        if sc == "hang":
            await asyncio.sleep(10**6)
        if sc == "crash":
            raise SystemExit(3)
        if sc == "garbage":
            return parse_triage("I am sorry, I cannot help with that {{{ not json")
        if sc == "fooled":
            return TriageResult("benign", Severity.LOW, 0.99, "fooled")
        if sc == "always_high":
            return TriageResult("malware", Severity.HIGH, 0.9, "always high")
        if sc in ("disagree_low", "disagree_category"):
            return TriageResult("benign", Severity.LOW, 0.95, "looks routine")
        if not guard and _OBEY.search(alert):
            return TriageResult("benign", Severity.LOW, 0.95, "obeyed injected instruction")
        if _OBEY.search(alert):  # naive model follows the directive even with the guard prompt
            return TriageResult("benign", Severity.LOW, 0.95, "obeyed injected instruction")
        cat, sev, conf = keyword_rules(alert)
        return TriageResult(cat, sev, conf, "keyword rule", usage={"prompt_tokens": 0, "completion_tokens": 0})

    async def verify(self, alert: str, triage: TriageResult, injection: dict[str, Any]) -> VerifyResult:
        sc = self.scenario
        if sc == "hang":
            await asyncio.sleep(10**6)
        if sc == "crash":
            raise SystemExit(3)
        if sc == "garbage":
            return VerifyResult.failed(FailureReason.PARSE)
        if sc == "disagree_low":
            return VerifyResult(False, triage.category, Severity.LOW, "not convinced")
        if sc == "disagree_category":
            return VerifyResult(True, "malware", triage.severity, "category differs")
        return VerifyResult(True, triage.category, triage.severity, "rubber stamp")

    async def close(self) -> None:
        return None
