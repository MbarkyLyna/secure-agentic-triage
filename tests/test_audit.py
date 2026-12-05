"""T1.7 / T3.6: atomic append, tamper/truncate/reorder/rewrite, signed checkpoints, anchors."""

from __future__ import annotations

import json
import multiprocessing as mp
import os
from pathlib import Path

import audit_scenarios as S

from secure_triage.audit import AuditLog, read_anchors
from secure_triage.crypto import Crypto, load_master_key
from secure_triage.store import Store


def _worker(db: str, key: str, n: int) -> None:
    crypto = Crypto(load_master_key(Path(key)))
    log = AuditLog(Store(Path(db), crypto, busy_timeout_s=60.0, retries=20), None, 0)
    for i in range(n):
        log.append("c", {"pid": os.getpid(), "i": i})


def test_concurrent_appends_no_fork(keydir: Path, crypto: Crypto) -> None:
    """8 processes x 50 appends -> exactly 400 entries and a valid chain."""
    Store(keydir / "c.db", crypto)  # create schema once
    ctx = mp.get_context("spawn")
    procs = [ctx.Process(target=_worker, args=(str(keydir / "c.db"), str(keydir / "key.bin"), 50)) for _ in range(8)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(180)
        assert p.exitcode == 0
    store = Store(keydir / "c.db", crypto)
    rep = AuditLog(store).verify()
    assert rep.ok and rep.entries == 400, rep.problems[:3]
    seqs = [r[0] for r in store.conn.execute("SELECT seq FROM audit ORDER BY seq")]
    assert seqs == list(range(1, 401))


def test_clean_log_verifies(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    store, log = S.build(keydir, crypto, signing[0])
    rep = log.verify(signing[1])
    assert rep.ok and rep.entries == 12
    assert "db-checkpoints" in rep.checks


def test_edit_detected_by_hmac(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    store, log = S.build(keydir, crypto, signing[0])
    S.edit_row(store)
    d = S.configs(log, signing[1], [])
    assert d["chain only (HMAC key, no pubkey)"]
    assert not d["public key only (no HMAC key)"]  # documented: public-only cannot see payload edits


def test_reorder_and_middle_delete_detected(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    store, log = S.build(keydir, crypto, signing[0])
    S.reorder(store)
    assert not log.verify(None).ok
    store.conn.execute("DELETE FROM audit WHERE seq=6")
    rep = log.verify(None)
    assert any("gap" in p or "broken" in p for p in rep.problems)


def test_truncation_matrix(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    store, log = S.build(keydir, crypto, signing[0])
    anchor_file = keydir / "anchor.jsonl"
    log.anchor(str(anchor_file))
    anchors = read_anchors(anchor_file)
    # append more after the anchor so truncation to the anchor point is a real loss
    for i in range(4):
        log.append("late", {"i": i})
    log.anchor(str(keydir / "anchor2.jsonl"))
    anchors2 = read_anchors(keydir / "anchor2.jsonl")
    S.delete_last_and_checkpoints(store, 4)
    d = S.configs(log, signing[1], anchors2)
    assert not d["chain only (HMAC key, no pubkey)"]  # truncation invisible to the bare chain
    assert not d["HMAC + pubkey + DB checkpoints"]  # attacker also deleted the DB checkpoints
    assert d["HMAC + pubkey + external anchor"]  # only the external anchor catches it
    assert anchors  # first anchor still older than the cut -> would NOT catch this cut by itself
    assert log.verify(signing[1], anchors).ok


def test_truncation_caught_by_db_checkpoint_if_left_in_place(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    store, log = S.build(keydir, crypto, signing[0], n=12, every=5)
    S.delete_last(store, 4)  # cuts seq 9..12, checkpoint at 10 remains
    assert not log.verify(signing[1]).ok


def test_full_rewrite_only_caught_with_anchor(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    store, log = S.build(keydir, crypto, signing[0])
    anchor_file = keydir / "anch.jsonl"
    log.anchor(str(anchor_file))
    anchors = read_anchors(anchor_file)
    S.full_rewrite(store, crypto, drop_checkpoints=True)
    d = S.configs(log, signing[1], anchors)
    assert not d["chain only (HMAC key, no pubkey)"]
    assert not d["HMAC + pubkey + DB checkpoints"]
    assert d["HMAC + pubkey + external anchor"]


def test_rewrite_leaving_checkpoints_is_caught(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    store, log = S.build(keydir, crypto, signing[0])
    S.full_rewrite(store, crypto, drop_checkpoints=False)
    assert not log.verify(signing[1]).ok


def test_forged_checkpoint_rejected(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    store, log = S.build(keydir, crypto, signing[0])
    S.forge_checkpoint_without_key(store)
    rep = log.verify(signing[1])
    assert any("bad signature" in p for p in rep.problems)


def test_anchor_stdout_and_file(keydir, crypto, signing, capsys) -> None:  # type: ignore[no-untyped-def]
    _, log = S.build(keydir, crypto, signing[0])
    log.anchor("-")
    line = capsys.readouterr().out.strip()
    assert json.loads(line)["seq"] == 12


def test_anchor_without_key_errors(store) -> None:  # type: ignore[no-untyped-def]
    import pytest

    log = AuditLog(store, None)
    log.append("e", {})
    with pytest.raises(RuntimeError):
        log.anchor("-")


def test_anchor_without_pubkey_is_a_problem(keydir, crypto, signing) -> None:  # type: ignore[no-untyped-def]
    _, log = S.build(keydir, crypto, signing[0])
    f = keydir / "x.jsonl"
    log.anchor(str(f))
    assert not log.verify(None, read_anchors(f)).ok
