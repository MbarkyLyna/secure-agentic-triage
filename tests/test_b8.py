"""B8: duplicate-id race, empty-alert failure reason, strictly read-only public verification."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path

import pytest

from conftest import make_pipeline
from secure_triage import cli
from secure_triage.agents.mock import MockBackend
from secure_triage.models import Alert, TriageResult


class _Slow(MockBackend):
    calls = 0

    async def triage(self, alert: str, *, guard: bool = True) -> TriageResult:
        type(self).calls += 1
        await asyncio.sleep(0.02)
        return await super().triage(alert, guard=guard)


def test_duplicate_ids_in_one_batch_are_processed_once(store, audit) -> None:  # type: ignore[no-untyped-def]
    _Slow.calls = 0
    pipe = make_pipeline(store, audit, _Slow())
    res = asyncio.run(
        pipe.run(
            [Alert("DUP", "5 failed logins from 10.0.0.1"), Alert("DUP", "5 failed logins from 10.0.0.1")],
            concurrency=2,
        )
    )
    assert _Slow.calls == 1
    assert sorted(bool(r.get("skipped")) for r in res) == [False, True]
    n = store.conn.execute("SELECT COUNT(*) FROM audit WHERE event = 'triage'").fetchone()[0]
    assert n == 1


def test_empty_alert_is_not_counted_as_a_parse_failure(store, audit) -> None:  # type: ignore[no-untyped-def]
    rec = asyncio.run(make_pipeline(store, audit, MockBackend()).process(Alert("E1", "   \n ")))
    assert rec["decision"] == "human_queue" and "empty_alert" in rec["reasons"]
    assert rec["failures"] == []


def test_public_only_verify_never_writes(
    keydir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TRIAGE_KEY_FILE", str(keydir / "key.bin"))
    monkeypatch.setenv("TRIAGE_DB", str(keydir / "t.db"))
    monkeypatch.setenv("TRIAGE_OUT_DIR", str(tmp_path / "runs"))
    inp = tmp_path / "in.jsonl"
    inp.write_text(json.dumps({"id": "A", "raw": "5 failed logins from 10.0.0.1"}) + "\n")
    assert cli.main(["run", "--input", str(inp), "--sandbox", "none"]) == 0
    import gc

    gc.collect()  # close the writer connection left by cli.main so its final WAL checkpoint cannot race the hash
    db = keydir / "t.db"
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    mtime = db.stat().st_mtime_ns
    assert cli.main(["verify", "--public-only"]) == 0
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before and db.stat().st_mtime_ns == mtime
    # (SQLite itself may create empty -wal/-shm side files for a read-only WAL open; the database file is untouched.)
    db.chmod(0o400)  # even a read-only file must verify
    assert cli.main(["verify", "--public-only"]) == 0
