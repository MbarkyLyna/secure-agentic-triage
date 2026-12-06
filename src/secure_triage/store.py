"""Encrypted SQLite store: records, vault, per-epoch keys. WAL mode, retried on lock."""

from __future__ import annotations

import os
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TypeVar

from .crypto import Crypto, DecryptError, EpochKeys, epoch_end, epoch_for

T = TypeVar("T")

SCHEMA = """
CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, ts REAL NOT NULL, epoch TEXT NOT NULL, blob TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vault(id TEXT PRIMARY KEY, ts REAL NOT NULL, epoch TEXT NOT NULL, blob TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS epochs(epoch TEXT PRIMARY KEY, created REAL NOT NULL, wrapped BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, ts REAL NOT NULL, event TEXT NOT NULL,
    blob TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checkpoints(id INTEGER PRIMARY KEY AUTOINCREMENT, seq INTEGER NOT NULL,
    head TEXT NOT NULL, ts REAL NOT NULL, sig TEXT NOT NULL);
"""


class StoreError(Exception):
    """Raised when the database stays unavailable (e.g. locked) after retries."""


class Store:
    """Thin wrapper over sqlite3 with explicit transactions and epoch-scoped encryption."""

    def __init__(
        self,
        path: Path,
        crypto: Crypto,
        busy_timeout_s: float = 30.0,
        retries: int = 5,
        retry_sleep_s: float = 0.2,
        read_only: bool = False,
    ) -> None:
        self.path = Path(path)
        self.crypto = crypto
        self.retries = retries
        self.retry_sleep_s = retry_sleep_s
        self._depth = 0
        self._epoch_cache: dict[str, EpochKeys] = {}
        if read_only:  # B8: strictly read-only (public verification must not modify the database it audits)
            self.conn = sqlite3.connect(
                f"{self.path.resolve().as_uri()}?mode=ro", uri=True, timeout=busy_timeout_s, isolation_level=None
            )
            self.conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_s * 1000)}")
            return
        self.conn = sqlite3.connect(str(self.path), timeout=busy_timeout_s, isolation_level=None)
        self.conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_s * 1000)}")
        self._retry(lambda: self.conn.execute("PRAGMA journal_mode=WAL"))
        self.conn.execute(
            "PRAGMA secure_delete=ON"
        )  # H3: freed pages are zeroed, not left readable (build default varies)
        self._retry(lambda: self.conn.executescript(SCHEMA))
        if os.name == "posix":
            os.chmod(self.path, 0o600)

    # ---- transactions ----
    def _retry(self, fn: Callable[[], T]) -> T:
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                return fn()
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                    raise
                last = exc
                time.sleep(self.retry_sleep_s * (attempt + 1))
        raise StoreError(f"database stayed locked after {self.retries} retries: {last}")

    @contextmanager
    def txn(self) -> Iterator[sqlite3.Connection]:
        """BEGIN IMMEDIATE ... COMMIT (re-entrant: only the outermost call begins/commits)."""
        if self._depth > 0:
            self._depth += 1
            try:
                yield self.conn
            finally:
                self._depth -= 1
            return
        self._retry(lambda: self.conn.execute("BEGIN IMMEDIATE"))
        self._depth = 1
        try:
            yield self.conn
        except BaseException:
            self._depth = 0
            self.conn.execute("ROLLBACK")
            raise
        self._depth = 0
        self.conn.execute("COMMIT")

    def close(self) -> None:
        self.conn.close()

    # ---- epochs ----
    def epoch_keys(self, epoch: str, create: bool = True) -> EpochKeys:
        """Return the keys for `epoch`, creating (and wrapping) a fresh secret when allowed."""
        if epoch in self._epoch_cache:
            return self._epoch_cache[epoch]
        with self.txn() as c:
            row = c.execute("SELECT wrapped FROM epochs WHERE epoch=?", (epoch,)).fetchone()
            if row is None:
                if not create:
                    raise DecryptError(f"epoch {epoch} key does not exist (destroyed or never created)")
                secret = secrets.token_bytes(32)
                c.execute(
                    "INSERT INTO epochs(epoch, created, wrapped) VALUES(?,?,?)",
                    (epoch, time.time(), self.crypto.wrap_secret(secret)),
                )
            else:
                secret = self.crypto.unwrap_secret(row[0])
        keys = EpochKeys(epoch, secret)
        self._epoch_cache[epoch] = keys
        return keys

    # ---- records / vault ----
    def save_decision(
        self, alert_id: str, record: dict[str, Any], vault: dict[str, Any], ts: float | None = None
    ) -> str:
        """Encrypt and upsert the record + vault under the current epoch key. Returns epoch id."""
        now = time.time() if ts is None else ts
        epoch = epoch_for(now)
        keys = self.epoch_keys(epoch)
        with self.txn() as c:
            c.execute(
                "INSERT OR REPLACE INTO records(id, ts, epoch, blob) VALUES(?,?,?,?)",
                (alert_id, now, epoch, keys.encrypt(record)),
            )
            c.execute(
                "INSERT OR REPLACE INTO vault(id, ts, epoch, blob) VALUES(?,?,?,?)",
                (alert_id, now, epoch, keys.encrypt(vault)),
            )
        return epoch

    def has_record(self, alert_id: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM records WHERE id=?", (alert_id,)).fetchone()
        return row is not None

    def _read(self, table: str, alert_id: str) -> Any:
        row = self.conn.execute(f"SELECT epoch, blob FROM {table} WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            raise KeyError(alert_id)
        keys = self.epoch_keys(row[0], create=False)
        return keys.decrypt(row[1])

    def get_record(self, alert_id: str) -> dict[str, Any]:
        result: dict[str, Any] = self._read("records", alert_id)
        return result

    def get_vault(self, alert_id: str) -> dict[str, Any]:
        """v2 vaults are `{"v": 2, "map": {token: [original per occurrence]}}`; v1 are `{token: [distinct forms]}`."""
        result: dict[str, Any] = self._read("vault", alert_id)
        return result

    def iter_records(self) -> Iterator[tuple[str, dict[str, Any]]]:
        """Yield (id, record) for records whose epoch key still exists."""
        rows = self.conn.execute("SELECT id, epoch, blob FROM records ORDER BY ts").fetchall()
        for alert_id, epoch, blob in rows:
            try:
                keys = self.epoch_keys(epoch, create=False)
                yield alert_id, keys.decrypt(blob)
            except DecryptError:
                continue

    # ---- retention ----
    def purge(self, days: float, now: float | None = None) -> dict[str, Any]:
        """Destroy epoch keys whose epoch ended more than `days` ago and delete their rows."""
        cutoff = (time.time() if now is None else now) - days * 86400
        destroyed: list[str] = []
        rows_deleted = 0
        with self.txn() as c:
            for (epoch,) in c.execute("SELECT epoch FROM epochs").fetchall():
                if epoch_end(epoch) <= cutoff:
                    destroyed.append(epoch)
            for epoch in destroyed:
                c.execute("DELETE FROM epochs WHERE epoch=?", (epoch,))
                rows_deleted += c.execute("DELETE FROM records WHERE epoch=?", (epoch,)).rowcount
                rows_deleted += c.execute("DELETE FROM vault WHERE epoch=?", (epoch,)).rowcount
        for epoch in destroyed:
            self._epoch_cache.pop(epoch, None)
        scrubbed = self._scrub() if destroyed else True
        return {"epochs_destroyed": destroyed, "rows_deleted": rows_deleted, "scrubbed": scrubbed}

    def _scrub(self) -> bool:
        """H3: make deletion real. Checkpoint the WAL, VACUUM (rewrites the file, dropping free pages), checkpoint again.

        Returns False if a checkpoint was blocked by another reader (old bytes may remain in the WAL until it is
        retried); the caller reports it, never claims destruction it did not achieve.
        """
        ok = True
        for stmt in ("PRAGMA wal_checkpoint(TRUNCATE)", "VACUUM", "PRAGMA wal_checkpoint(TRUNCATE)"):
            row = self._retry(lambda stmt=stmt: self.conn.execute(stmt).fetchone())  # type: ignore[misc]
            if stmt.startswith("PRAGMA wal_checkpoint") and row is not None and row[0] != 0:
                ok = False  # busy: a reader blocked the truncate
        return ok
