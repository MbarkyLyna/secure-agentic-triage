"""HMAC-chained audit log with Ed25519-signed checkpoints and external anchors.

What this gives (see THREAT_MODEL.md for the limits):
* the HMAC chain detects in-place edits, reordering and mid-chain deletion by anyone
  who does NOT hold the audit MAC key;
* signed checkpoints can be verified with the PUBLIC key only;
* an anchor stored outside the host bounds truncation and full rewrites to the
  history that existed when the anchor was taken.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .crypto import sign_checkpoint, verify_checkpoint
from .store import Store

GENESIS = "GENESIS"


def entry_hash(mac_key: bytes, seq: int, prev: str, ts: float, event: str, blob: str) -> str:
    """Keyed hash binding an entry to its position (seq), predecessor and content."""
    msg = f"{seq}|{prev}|{ts!r}|{event}|{blob}".encode()
    return hmac.new(mac_key, msg, hashlib.sha256).hexdigest()


@dataclass
class VerifyReport:
    """Result of verifying the audit log. `checks` lists what was actually checked."""

    ok: bool
    entries: int = 0
    head: str = GENESIS
    problems: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)


class AuditLog:
    """Append-only log living in the same SQLite file as the records."""

    def __init__(
        self,
        store: Store,
        signing_key: Ed25519PrivateKey | None = None,
        checkpoint_every: int = 100,
    ) -> None:
        self.store = store
        self.signing_key = signing_key
        self.checkpoint_every = checkpoint_every

    def append(self, event: str, payload: dict[str, Any]) -> tuple[int, str]:
        """Atomically append an entry (head read + insert in one BEGIN IMMEDIATE transaction)."""
        blob = self.store.crypto.encrypt_audit(payload)
        ts = time.time()
        with self.store.txn() as c:
            row = c.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (row[0] + 1, row[1]) if row else (1, GENESIS)
            h = entry_hash(self.store.crypto.audit_mac_key, seq, prev, ts, event, blob)
            c.execute(
                "INSERT INTO audit(seq, ts, event, blob, prev, hash) VALUES(?,?,?,?,?,?)",
                (seq, ts, event, blob, prev, h),
            )
            if self.signing_key is not None and self.checkpoint_every > 0 and seq % self.checkpoint_every == 0:
                self._write_checkpoint(seq, h)
        return seq, h

    def _write_checkpoint(self, seq: int, head: str) -> dict[str, Any]:
        assert self.signing_key is not None
        ts = time.time()
        sig = sign_checkpoint(self.signing_key, seq, head, ts)
        self.store.conn.execute(
            "INSERT INTO checkpoints(seq, head, ts, sig) VALUES(?,?,?,?)", (seq, head, ts, sig)
        )
        return {"version": 1, "seq": seq, "head": head, "ts": ts, "sig": sig}

    def checkpoint(self) -> dict[str, Any]:
        """Sign the current head now (also the basis for `anchor`)."""
        if self.signing_key is None:
            raise RuntimeError("no signing key configured")
        with self.store.txn() as c:
            row = c.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            if row is None:
                raise RuntimeError("audit log is empty")
            return self._write_checkpoint(row[0], row[1])

    def anchor(self, out: str) -> dict[str, Any]:
        """Emit a fresh signed checkpoint to `out` (path appended as JSONL, or `-` for stdout)."""
        cp = self.checkpoint()
        line = json.dumps(cp, sort_keys=True)
        if out == "-":
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        else:
            with open(out, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return cp

    def verify(
        self,
        public_key: Ed25519PublicKey | None = None,
        anchors: list[dict[str, Any]] | None = None,
        check_hmac: bool = True,
    ) -> VerifyReport:
        """Verify chain integrity, stored checkpoints and external anchors."""
        rep = VerifyReport(ok=True)
        rows = self.store.conn.execute(
            "SELECT seq, ts, event, blob, prev, hash FROM audit ORDER BY seq"
        ).fetchall()
        hashes: dict[int, str] = {}
        prev = GENESIS
        expected = 1
        for seq, ts, event, blob, p, h in rows:
            if seq != expected:
                rep.problems.append(f"sequence gap: expected {expected}, found {seq}")
                expected = seq
            if p != prev:
                rep.problems.append(f"broken link at seq {seq}")
            if check_hmac and h != entry_hash(self.store.crypto.audit_mac_key, seq, p, ts, event, blob):
                rep.problems.append(f"hash mismatch at seq {seq} (edited entry)")
            hashes[seq] = h
            prev = h
            expected += 1
        rep.entries, rep.head = len(rows), prev
        rep.checks.append("links+sequence")
        if check_hmac:
            rep.checks.append("hmac")
        self._check_checkpoints(rep, hashes, public_key)
        self._check_anchors(rep, hashes, public_key, anchors or [])
        rep.ok = not rep.problems
        return rep

    def _check_checkpoints(
        self, rep: VerifyReport, hashes: dict[int, str], pub: Ed25519PublicKey | None
    ) -> None:
        if pub is None:
            return
        rep.checks.append("db-checkpoints")
        cps = self.store.conn.execute("SELECT seq, head, ts, sig FROM checkpoints ORDER BY id").fetchall()
        for seq, head, ts, sig in cps:
            if not verify_checkpoint(pub, seq, head, ts, sig):
                rep.problems.append(f"checkpoint at seq {seq}: bad signature")
            elif hashes.get(seq) != head:
                rep.problems.append(f"checkpoint at seq {seq}: entry missing or rewritten (truncation/rewrite)")

    @staticmethod
    def _check_anchors(
        rep: VerifyReport,
        hashes: dict[int, str],
        pub: Ed25519PublicKey | None,
        anchors: list[dict[str, Any]],
    ) -> None:
        if not anchors:
            return
        rep.checks.append("external-anchor")
        if pub is None:
            rep.problems.append("anchor given but no public key to verify it")
            return
        for a in anchors:
            seq, head = int(a["seq"]), str(a["head"])
            if not verify_checkpoint(pub, seq, head, float(a["ts"]), str(a["sig"])):
                rep.problems.append(f"anchor seq {seq}: bad signature")
            elif hashes.get(seq) != head:
                rep.problems.append(f"anchor seq {seq}: not in chain (truncated or rewritten since anchor)")


def read_anchors(path: Path) -> list[dict[str, Any]]:
    """Read a JSONL (or single-JSON) anchor file."""
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out
