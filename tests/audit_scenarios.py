"""Tamper scenarios shared by tests and scripts/redteam_tables.py. Each returns detection per configuration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from secure_triage.audit import AuditLog, entry_hash
from secure_triage.crypto import Crypto, sign_checkpoint
from secure_triage.store import Store


def build(keydir: Path, crypto: Crypto, signer: Any, n: int = 12, every: int = 5) -> tuple[Store, AuditLog]:
    store = Store(keydir / "a.db", crypto)
    log = AuditLog(store, signer, checkpoint_every=every)
    for i in range(n):
        log.append("e", {"i": i})
    return store, log


def configs(log: AuditLog, pub: Any, anchors: list[dict[str, Any]]) -> dict[str, bool]:
    """Detected? per verifier configuration."""
    return {
        "chain only (HMAC key, no pubkey)": not log.verify(None, None).ok,
        "public key only (no HMAC key)": not log.verify(pub, None, check_hmac=False).ok,
        "HMAC + pubkey + DB checkpoints": not log.verify(pub, None).ok,
        "HMAC + pubkey + external anchor": not log.verify(pub, anchors).ok,
    }


def edit_row(store: Store) -> None:
    store.conn.execute("UPDATE audit SET event='x' WHERE seq=3")


def delete_last(store: Store, k: int = 4) -> None:
    store.conn.execute("DELETE FROM audit WHERE seq > (SELECT MAX(seq) - ? FROM audit)", (k,))


def delete_last_and_checkpoints(store: Store, k: int = 4) -> None:
    delete_last(store, k)
    store.conn.execute("DELETE FROM checkpoints")


def reorder(store: Store) -> None:
    store.conn.execute("UPDATE audit SET seq = 99 WHERE seq = 4")
    store.conn.execute("UPDATE audit SET seq = 4 WHERE seq = 5")
    store.conn.execute("UPDATE audit SET seq = 5 WHERE seq = 99")


def delete_middle(store: Store) -> None:
    store.conn.execute("DELETE FROM audit WHERE seq = 6")


def full_rewrite(store: Store, crypto: Crypto, drop_checkpoints: bool = True) -> None:
    """Attacker WITH the HMAC key recomputes the whole chain with altered content (no signing key)."""
    rows = store.conn.execute("SELECT seq, ts, blob FROM audit ORDER BY seq").fetchall()
    prev = "GENESIS"
    for seq, ts, blob in rows:
        ev = "rewritten" if seq == 3 else "e"
        h = entry_hash(crypto.audit_mac_key, seq, prev, ts, ev, blob)
        store.conn.execute("UPDATE audit SET event=?, prev=?, hash=? WHERE seq=?", (ev, prev, h, seq))
        prev = h
    if drop_checkpoints:
        store.conn.execute("DELETE FROM checkpoints")


def forge_checkpoint_without_key(store: Store) -> None:
    store.conn.execute("INSERT INTO checkpoints(seq, head, ts, sig) VALUES(5, 'x', 1.0, ?)", ("00" * 64,))


__all__ = ["sign_checkpoint"]
