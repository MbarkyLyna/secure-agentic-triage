"""Shared fixtures."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from secure_triage.audit import AuditLog
from secure_triage.config import Settings
from secure_triage.crypto import (
    Crypto,
    generate_master_key,
    generate_signing_key,
    load_master_key,
    load_public_key,
    load_signing_key,
)
from secure_triage.store import Store


@pytest.fixture
def keydir(tmp_path: Path) -> Path:
    generate_master_key(tmp_path / "key.bin")
    generate_signing_key(tmp_path / "key.bin.ed25519")
    return tmp_path


@pytest.fixture
def crypto(keydir: Path) -> Crypto:
    return Crypto(load_master_key(keydir / "key.bin"))


@pytest.fixture
def store(keydir: Path, crypto: Crypto) -> Store:
    return Store(keydir / "t.db", crypto, busy_timeout_s=2.0, retries=2, retry_sleep_s=0.05)


@pytest.fixture
def signing(keydir: Path):  # type: ignore[no-untyped-def]
    return load_signing_key(keydir / "key.bin.ed25519"), load_public_key(keydir / "key.bin.ed25519.pub")


@pytest.fixture
def audit(store: Store, signing) -> AuditLog:  # type: ignore[no-untyped-def]
    return AuditLog(store, signing[0], checkpoint_every=5)


@pytest.fixture
def settings(keydir: Path) -> Settings:
    s = Settings()
    s.key_file = keydir / "key.bin"
    s.db_path = keydir / "t.db"
    s.call_timeout_s = 3.0
    s.out_dir = keydir / "runs"
    return s


def clean_env() -> dict[str, str]:
    """Environment for CLI subprocesses (no inherited secrets/config)."""
    keep = {
        k: v
        for k, v in os.environ.items()
        if k
        in ("PATH", "SYSTEMROOT", "PYTHONPATH", "HOME", "TEMP", "TMP", "USERNAME", "USER", "LOGNAME", "USERPROFILE")
    }
    return keep


def make_pipeline(store, audit, backend, **kw):  # type: ignore[no-untyped-def]
    from secure_triage.floor import Floor
    from secure_triage.pipeline import Pipeline
    from secure_triage.policy import PolicyConfig

    cfg = kw.pop("cfg", None) or PolicyConfig()
    return Pipeline(backend, store, audit, Floor(), cfg, kw.pop("max_chars", 8000), **kw)
