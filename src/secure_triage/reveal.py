"""Audited re-identification: `reveal` writes the audit event BEFORE any data is returned."""

from __future__ import annotations

import getpass
from dataclasses import dataclass

from .anonymize import deanonymize
from .audit import AuditLog
from .crypto import DecryptError
from .store import Store


class RevealError(Exception):
    """Raised when a reveal is refused or impossible (empty reason, purged, unknown id)."""


@dataclass
class Revealed:
    alert_id: str
    text: str
    actor: str


def reveal(store: Store, audit: AuditLog, alert_id: str, reason: str, actor: str | None = None) -> Revealed:
    """De-pseudonymize one alert. The actor is self-asserted (no authentication) -- see THREAT_MODEL.md."""
    if not reason or not reason.strip():
        raise RevealError("a non-empty --reason is required")
    who = actor or getpass.getuser()
    audit.append("reveal", {"id": alert_id, "actor": who, "reason": reason.strip()})
    try:
        record = store.get_record(alert_id)
        vault = store.get_vault(alert_id)
    except KeyError as exc:
        audit.append("reveal_failed", {"id": alert_id, "actor": who, "why": "unknown or purged id"})
        raise RevealError(f"no record for {alert_id} (never stored, or purged)") from exc
    except DecryptError as exc:
        audit.append("reveal_failed", {"id": alert_id, "actor": who, "why": "epoch key destroyed"})
        raise RevealError(f"{alert_id}: epoch key destroyed; identities are no longer recoverable") from exc
    return Revealed(alert_id, deanonymize(str(record.get("alert", "")), vault), who)
