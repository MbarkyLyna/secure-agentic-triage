"""The triage pipeline: sanitize -> pseudonymize -> detect -> triage -> verify -> decide -> persist."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from . import injection as inj
from .agents.base import AgentBackend
from .anonymize import Anonymizer, truncate_anonymized
from .audit import AuditLog
from .crypto import epoch_for
from .floor import Floor, FloorResult
from .models import Alert, Decision, Severity, TriageResult, VerifyResult
from .policy import PolicyConfig, PolicyOutput, decide, verification_reasons
from .sinks import Sink
from .store import Store, StoreError


@dataclass
class Assessment:
    """Everything computed for one alert before persistence (also used by the evaluator)."""

    alert_id: str
    anon_text: str
    vault: dict[str, list[str]]
    triage: TriageResult
    verifier: VerifyResult | None
    verifier_alt: VerifyResult | None
    verify_reasons: list[str]
    floor: FloorResult
    injection: inj.InjectionReport
    truncated: bool
    policy: PolicyOutput
    ms: float
    usage: dict[str, int] = field(default_factory=dict)
    would_have_decided: Decision | None = None  # set only in shadow mode: the decision before shadow forced a human

    @property
    def failures(self) -> list[str]:
        out = []
        if self.triage.failure:
            out.append(f"triage:{self.triage.failure.value}")
        if self.verifier is not None and self.verifier.failure:
            out.append(f"verify:{self.verifier.failure.value}")
        return out


def sanitize_input(raw: str | bytes, max_chars: int) -> tuple[str, bool]:
    """Decode bytes safely, drop NULs/control chars, and cap length. Returns (text, truncated)."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    if len(text) > max_chars:
        return text[:max_chars], True
    return text, False


def _usage(*items: TriageResult | VerifyResult | None) -> dict[str, int]:
    total: dict[str, int] = {}
    for it in items:
        if it is None:
            continue
        for k, v in it.usage.items():
            total[k] = total.get(k, 0) + v
    return total


class Pipeline:
    """Wires the components together. One instance per CLI invocation."""

    def __init__(
        self,
        backend: AgentBackend,
        store: Store,
        audit: AuditLog,
        floor: Floor,
        cfg: PolicyConfig,
        max_alert_chars: int = 8000,
        sink: Sink | None = None,
        alt_verifier: AgentBackend | None = None,
        use_ner: bool = False,
        max_raw_chars: int = 2_000_000,
        shadow: bool = False,
    ) -> None:
        self.backend, self.store, self.audit, self.floor = backend, store, audit, floor
        self.cfg, self.max_chars, self.sink, self.alt_verifier = cfg, max_alert_chars, sink, alt_verifier
        self._use_ner = use_ner
        self.max_raw_chars = max_raw_chars
        self.shadow = shadow  # record decisions, never auto-close, emit nothing to sinks
        self._anonymizers: dict[str, Anonymizer] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def anonymizer(self) -> Anonymizer:
        epoch = epoch_for(time.time())
        if epoch not in self._anonymizers:
            keys = self.store.epoch_keys(epoch)
            self._anonymizers[epoch] = Anonymizer(keys.pseudonym_key, ner=self._use_ner)
        return self._anonymizers[epoch]

    async def assess(
        self,
        alert_id: str,
        raw: str | bytes,
        *,
        verify_mode: str = "auto",
        anonymize: bool = True,
        guard: bool = True,
    ) -> Assessment:
        """Run detection, agents and policy for one alert (no persistence).

        `verify_mode`: `auto` (production gating), `always` (evaluation: always run the verifier) or
        `never` (triage only).
        """
        t0 = time.perf_counter()
        text, oversize = sanitize_input(raw, self.max_raw_chars)  # detectors see everything up to the raw cap (B2.4)
        report = inj.detect(text)
        floor = self.floor.evaluate(text)
        if anonymize:
            full, full_vault = await asyncio.to_thread(self.anonymizer().anonymize, text)  # keep the loop free (B2.3)
        else:
            full, full_vault = text, {}
        anon, vault, cut = truncate_anonymized(full, full_vault, self.max_chars)  # B3: cut after pseudonymization
        was_truncated = oversize or cut
        if not text.strip():
            return self._empty(alert_id, report, floor, t0)
        triage = await self.backend.triage(anon, guard=guard)
        reasons = verification_reasons(triage, alert_id, self.cfg, report.flagged, floor)
        verifier: VerifyResult | None = None
        alt: VerifyResult | None = None
        run_verifier = verify_mode != "never" and (
            bool(reasons) or (verify_mode == "always" and triage.failure is None)
        )
        if run_verifier:
            verifier = await self.backend.verify(anon, triage, report.to_dict())
            if self.alt_verifier is not None:
                alt = await self.alt_verifier.verify(anon, triage, report.to_dict())
        used = verifier if reasons else None
        extra = (("oversize_input",) if oversize else ()) + (("truncated_input",) if was_truncated else ())
        pol = decide(triage, used, floor, report.flagged, self.cfg, extra)
        ms = (time.perf_counter() - t0) * 1000
        return Assessment(
            alert_id,
            anon,
            vault,
            triage,
            verifier,
            alt,
            reasons,
            floor,
            report,
            was_truncated,
            pol,
            ms,
            _usage(triage, verifier, alt),
        )

    def _empty(self, alert_id: str, report: inj.InjectionReport, floor: FloorResult, t0: float) -> Assessment:
        pol = PolicyOutput(Severity.MEDIUM, "unknown", Decision.HUMAN_QUEUE, ["empty_alert"])
        return Assessment(
            alert_id,
            "",
            {},
            TriageResult("unknown", Severity.MEDIUM, 0.0, "empty alert"),  # B8: no failure; reason is `empty_alert`
            None,
            None,
            [],
            floor,
            report,
            False,
            pol,
            (time.perf_counter() - t0) * 1000,
        )

    def decision_record(self, a: Assessment) -> dict[str, Any]:
        """Pseudonymized record emitted to sinks and shown by `queue`."""
        v = a.verifier
        return {
            "id": a.alert_id,
            "decision": a.policy.decision.value,
            "severity": a.policy.severity.value,
            "category": a.policy.category,
            "reasons": a.policy.reasons,
            "verifier": None
            if v is None
            else {
                "agree": v.agree,
                "category": v.category,
                "severity": v.severity.value if v.severity else None,
                "failure": v.failure.value if v.failure else None,
            },
            "injection": a.injection.flagged,
            "injection_indicators": a.injection.indicators,
            "floor": a.floor.to_dict(),
            "truncated": a.truncated,
            "failures": a.failures,
            "alert": a.anon_text,
            **(
                {"shadow": True, "would_have_decided": a.would_have_decided.value}
                if a.would_have_decided is not None
                else {}
            ),
        }

    async def process(self, alert: Alert, *, force: bool = False) -> dict[str, Any]:
        """Assess, persist (record + vault + audit in ONE transaction) and emit to the sink."""
        lock = self._locks.setdefault(alert.id, asyncio.Lock())  # B8: duplicate ids in flight are serialized
        async with lock:
            if not force and self.store.has_record(alert.id):
                rec = self.store.get_record(alert.id)
                return {**rec, "skipped": True}
            a = await self.assess(alert.id, alert.raw)
            if self.shadow:
                a = self._shadowed(a)
            return self.persist(alert.id, a)

    @staticmethod
    def _shadowed(a: Assessment) -> Assessment:
        """Shadow mode: remember what the model WOULD have done, and make sure a human sees every auto-close."""
        would = a.policy.decision
        pol = a.policy
        if would is Decision.AUTO_CLOSE:
            pol = PolicyOutput(pol.severity, pol.category, Decision.HUMAN_QUEUE, [*pol.reasons, "shadow_mode"])
        return replace(a, policy=pol, would_have_decided=would)

    def persist(self, alert_id: str, a: Assessment) -> dict[str, Any]:
        """Store record + vault and append the audit event atomically, then emit to the sink."""
        record = self.decision_record(a)
        audit_payload = {
            "id": a.alert_id,
            "decision": record["decision"],
            "severity": record["severity"],
            "verified": a.verifier is not None,
            "verify_reasons": a.verify_reasons,
            "floor": a.floor.hits,
            "floor_negated": a.floor.negated,
            "injection": a.injection.flagged,
            "failures": a.failures,
            "truncated": a.truncated,
        }
        with self.store.txn():
            self.store.save_decision(alert_id, record, {"v": 2, "map": a.vault})  # vault v2 (B7)
            self.audit.append("triage", audit_payload)
        if self.sink is not None and not self.shadow:  # shadow mode: nothing leaves that could trigger action
            self.sink.emit({k: v for k, v in record.items() if k != "alert"})
        return record

    def _escalate_error(self, alert_id: str, exc: Exception) -> dict[str, Any]:
        """An unexpected exception while processing one alert: audit it, emit a human_queue escalation, keep going.

        The record is NOT persisted, so an idempotent re-run retries the alert. It carries no alert text and no
        exception message (either could contain sensitive data); only the exception class.
        """
        name = type(exc).__name__
        self.audit.append("process_error", {"id": alert_id, "exc_class": name})
        record: dict[str, Any] = {
            "id": alert_id,
            "decision": Decision.HUMAN_QUEUE.value,
            "severity": Severity.MEDIUM.value,
            "category": "unknown",
            "reasons": [f"pipeline_error:{name}"],
            "verifier": None,
            "injection": False,
            "injection_indicators": [],
            "floor": {"hits": [], "negated": []},
            "truncated": False,
            "failures": [],
            "error": True,
        }
        if self.sink is not None and not self.shadow:
            self.sink.emit(record)
        return record

    async def run(self, alerts: Iterable[Alert], concurrency: int = 1) -> list[dict[str, Any]]:
        """Process alerts with bounded concurrency."""
        sem = asyncio.Semaphore(max(1, concurrency))

        async def one(al: Alert) -> dict[str, Any]:
            async with sem:
                try:
                    return await self.process(al)
                except StoreError:
                    raise  # cannot persist = cannot be trusted: fatal
                except Exception as exc:  # per-alert isolation (B4); BaseException still propagates
                    return self._escalate_error(al.id, exc)

        return list(await asyncio.gather(*(one(a) for a in alerts)))
