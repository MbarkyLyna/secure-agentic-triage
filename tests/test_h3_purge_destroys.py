"""H3: purge must destroy bytes on disk (free pages and WAL included), not just delete rows."""

from __future__ import annotations

from pathlib import Path

from secure_triage.store import Store

MARK_TS = 1_700_000_000.0  # an old epoch


def _raw(store: Store) -> bytes:
    data = store.path.read_bytes()
    wal = Path(str(store.path) + "-wal")
    return data + (wal.read_bytes() if wal.exists() else b"")


def test_purge_leaves_no_ciphertext_or_wrapped_key_on_disk(store: Store) -> None:
    for i in range(40):
        store.save_decision(f"OLD{i}", {"id": f"OLD{i}", "note": "x" * 400}, {"IP": [f"10.0.0.{i}"]}, ts=MARK_TS)
    old_blobs = [r[0].encode() for r in store.conn.execute("SELECT blob FROM records").fetchall()]
    old_vault = [r[0].encode() for r in store.conn.execute("SELECT blob FROM vault").fetchall()]
    wrapped = [
        bytes(r[0]) if not isinstance(r[0], str) else r[0].encode()
        for r in store.conn.execute("SELECT wrapped FROM epochs").fetchall()
    ]
    assert all(b in _raw(store) for b in old_blobs + old_vault + wrapped), (
        "precondition: the data is on disk before purge"
    )
    out = store.purge(0, now=4_000_000_000.0)
    assert out["rows_deleted"] == 80
    raw = _raw(store)
    leaked = [b[:40] for b in old_blobs + old_vault + wrapped if b in raw]
    assert leaked == [], f"{len(leaked)} destroyed blobs/keys still readable in .db/-wal"


def test_purge_reports_scrubbed_and_keeps_live_data(store: Store) -> None:
    store.save_decision("OLD", {"id": "OLD"}, {}, ts=MARK_TS)
    store.save_decision("NEW", {"id": "NEW"}, {})
    out = store.purge(30, now=None)
    assert out["scrubbed"] is True and out["epochs_destroyed"]
    assert store.get_record("NEW")["id"] == "NEW"


def test_secure_delete_pragma_is_on(store: Store) -> None:
    assert store.conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
