"""Audited re-identification: `reveal` writes the audit event BEFORE any data is returned."""

from __future__ import annotations

import getpass
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from .anonymize import deanonymize, deanonymize_v1
from .audit import AuditLog
from .crypto import DecryptError
from .store import Store


class RevealError(Exception):
    """Raised when a reveal is refused or impossible (empty reason, purged, unknown id)."""


def current_user() -> str:
    """OS user name, or `unknown` when the environment has none (services, scheduled tasks); never raises."""
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return "unknown"


class RevealDenied(Exception):
    """The OS account is not allowed to run `reveal` (gate item 7)."""


def check_reveal_access() -> str:
    """Access control by OS account (NOT strong authentication): the current user must be listed in the file named by
    TRIAGE_REVEAL_ALLOWLIST (one username per line, `#` comments), and that file must be a regular file owned by the
    current user with no group/other permissions (0600). Anyone who can become that OS user, or who holds the master key
    and DB, can still reveal; see THREAT_MODEL.md. Returns the OS user name for the audit event.
    """
    user = current_user()
    if user == "unknown":
        raise RevealDenied("cannot determine the OS user (no USERNAME/USER/LOGNAME in the environment)")
    path_s = os.environ.get("TRIAGE_REVEAL_ALLOWLIST")
    if not path_s:
        raise RevealDenied("TRIAGE_REVEAL_ALLOWLIST is not set: no one is allowed to reveal")
    path = Path(path_s)
    try:
        st = path.stat()
    except OSError as exc:
        raise RevealDenied(f"allowlist file unreadable: {exc.strerror}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise RevealDenied("allowlist must be a regular file")
    if os.name == "posix":
        if st.st_uid != os.geteuid():
            raise RevealDenied("allowlist must be owned by the user running reveal")
        if st.st_mode & 0o077:
            raise RevealDenied("allowlist must have mode 0600 (no group/other access)")
    names = {
        ln.strip()
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    }
    if user not in names:
        raise RevealDenied(f"OS user {user!r} is not in the reveal allowlist")
    return user


@dataclass
class Revealed:
    alert_id: str
    text: str
    actor: str


def reveal(
    store: Store, audit: AuditLog, alert_id: str, reason: str, actor: str | None = None, os_user: str | None = None
) -> Revealed:
    """De-pseudonymize one alert. `actor` is only a self-asserted label; `os_user` (from the allowlist check) is what
    access control rests on -- see THREAT_MODEL.md."""
    if not reason or not reason.strip():
        raise RevealError("a non-empty --reason is required")
    who = actor or current_user()
    audit.append(
        "reveal", {"id": alert_id, "actor": who, "os_user": os_user or current_user(), "reason": reason.strip()}
    )
    try:
        record = store.get_record(alert_id)
        vault = store.get_vault(alert_id)
    except KeyError as exc:
        audit.append("reveal_failed", {"id": alert_id, "actor": who, "why": "unknown or purged id"})
        raise RevealError(f"no record for {alert_id} (never stored, or purged)") from exc
    except DecryptError as exc:
        audit.append("reveal_failed", {"id": alert_id, "actor": who, "why": "epoch key destroyed"})
        raise RevealError(f"{alert_id}: epoch key destroyed; identities are no longer recoverable") from exc
    alert_text = str(record.get("alert", ""))
    if isinstance(vault, dict) and vault.get("v") == 2:  # B7: per-occurrence originals, exact restore
        text = deanonymize(alert_text, vault["map"])
    else:  # legacy v1 vault: distinct forms, first form wins (unchanged behaviour)
        text = deanonymize_v1(alert_text, vault)
    return Revealed(alert_id, text, who)
