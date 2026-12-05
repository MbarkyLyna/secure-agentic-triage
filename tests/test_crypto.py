"""T3.5: HKDF sub-keys, epochs, crypto-shredding, key file safety, signing."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from secure_triage import crypto as C
from secure_triage.store import Store


def test_hkdf_deterministic_and_independent() -> None:
    s = b"s" * 32
    assert C.hkdf(s, "a") == C.hkdf(s, "a")
    assert C.hkdf(s, "a") != C.hkdf(s, "b")
    assert C.hkdf(s, "a") != C.hkdf(b"t" * 32, "a")
    assert len(C.hkdf(s, "a", 64)) == 64


def test_hkdf_known_vector_rfc5869_style() -> None:
    """Our HKDF wrapper must equal cryptography's HKDF with the same info (guards accidental changes)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    ref = HKDF(hashes.SHA256(), 32, None, b"secure-triage/v1/audit-mac").derive(b"z" * 32)
    assert C.hkdf(b"z" * 32, "audit-mac") == ref


def test_master_key_file_rules(tmp_path: Path) -> None:
    p = tmp_path / "k"
    key = C.generate_master_key(p)
    assert C.load_master_key(p) == key
    with pytest.raises(FileExistsError):
        C.generate_master_key(p)
    if os.name == "posix":
        assert oct(p.stat().st_mode & 0o777) == "0o600"
        p.chmod(0o644)
        with pytest.raises(C.KeyError_, match="0600"):
            C.load_master_key(p)
    with pytest.raises(C.KeyError_):
        C.load_master_key(None)
    (tmp_path / "short").write_bytes(b"x")
    if os.name == "posix":
        (tmp_path / "short").chmod(0o600)
    with pytest.raises(C.KeyError_):
        C.load_master_key(tmp_path / "short")


def test_audit_and_epoch_keys_are_independent(crypto: C.Crypto) -> None:
    ek = C.EpochKeys("2026-12", b"e" * 32)
    blob = ek.encrypt({"a": 1})
    with pytest.raises(C.DecryptError):
        crypto.decrypt_audit(blob)
    assert ek.pseudonym_key != crypto.audit_mac_key


def test_epoch_helpers() -> None:
    assert C.epoch_for(1798761600 - 1) == "2026-12"
    assert C.epoch_for(1798761600) == "2027-01"
    assert C.epoch_end("2026-12") == 1798761600.0


def test_purge_then_decrypt_fails_and_current_epoch_intact(keydir: Path, crypto: C.Crypto) -> None:
    store = Store(keydir / "p.db", crypto)
    old, now = time.time() - 120 * 86400, time.time()
    store.save_decision("OLD", {"x": 1}, {"<T>": ["v"]}, ts=old)
    store.save_decision("NEW", {"x": 2}, {"<T>": ["w"]}, ts=now)
    blob = store.conn.execute("SELECT blob FROM records WHERE id='OLD'").fetchone()[0]
    keys_before = store.epoch_keys(C.epoch_for(old), create=False)
    assert keys_before.decrypt(blob) == {"x": 1}
    res = store.purge(30)
    assert C.epoch_for(old) in res["epochs_destroyed"] and C.epoch_for(now) not in res["epochs_destroyed"]
    fresh = Store(keydir / "p.db", crypto)  # no cache: the key must really be gone
    with pytest.raises(C.DecryptError):
        fresh.epoch_keys(C.epoch_for(old), create=False).decrypt(blob)
    with pytest.raises(KeyError):
        fresh.get_record("OLD")
    assert fresh.get_record("NEW") == {"x": 2}
    assert fresh.get_vault("NEW") == {"<T>": ["w"]}


def test_pseudonyms_differ_across_epochs(store: Store) -> None:
    a = store.epoch_keys("2026-01").pseudonym_key
    b = store.epoch_keys("2026-02").pseudonym_key
    assert a != b


def test_wrong_master_key_cannot_unwrap(keydir: Path, store: Store) -> None:
    store.epoch_keys("2026-05")
    other = C.Crypto(os.urandom(32))
    s2 = Store(keydir / "t.db", other)
    with pytest.raises(C.KeyError_):
        s2.epoch_keys("2026-05")


def test_signing_roundtrip(tmp_path: Path) -> None:
    C.generate_signing_key(tmp_path / "s")
    priv, pub = C.load_signing_key(tmp_path / "s"), C.load_public_key(tmp_path / "s.pub")
    sig = C.sign_checkpoint(priv, 5, "h", 1.5)
    assert C.verify_checkpoint(pub, 5, "h", 1.5, sig)
    assert not C.verify_checkpoint(pub, 6, "h", 1.5, sig)
    assert not C.verify_checkpoint(pub, 5, "h", 1.5, "zz")


def test_harden_process_returns_bool() -> None:
    assert isinstance(C.harden_process(), bool)
