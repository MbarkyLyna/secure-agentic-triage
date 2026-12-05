"""Key handling, HKDF sub-key derivation, per-epoch keys and Ed25519 signing.

Design notes (see docs/adr/0002-key-management.md):
* The master key is 32 random bytes read from a 0600 key file (or the OS keyring).
  It is never read from a long-lived environment variable that children inherit.
* Independent sub-keys come from HKDF-SHA256 with distinct `info` labels.
* Each retention epoch (calendar month) has its own random secret, stored wrapped by
  the master-derived wrap key. Deleting an epoch secret makes that epoch's blobs
  undecryptable and its pseudonym tokens non-recomputable (crypto-shredding).
"""

from __future__ import annotations

import base64
import calendar
import contextlib
import ctypes
import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MASTER_LEN = 32
_INFO = b"secure-triage/v1/"


class KeyError_(Exception):
    """Raised for missing, malformed or unsafe key material."""


class DecryptError(Exception):
    """Raised when a blob cannot be decrypted (wrong or destroyed key)."""


def hkdf(secret: bytes, label: str, length: int = 32) -> bytes:
    """Derive an independent sub-key from `secret` using HKDF-SHA256 and a distinct label."""
    return HKDF(
        algorithm=hashes.SHA256(), length=length, salt=None, info=_INFO + label.encode()
    ).derive(secret)


def _fernet(key32: bytes) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(key32))


def write_secret_file(path: Path, data: bytes, force: bool = False) -> None:
    """Create `path` with mode 0600 (POSIX) and refuse to overwrite unless `force`."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    if os.name == "posix":
        os.chmod(path, 0o600)


def check_key_file_mode(path: Path) -> None:
    """On POSIX refuse key files readable by group/other. Windows ACLs are not checked."""
    if os.name != "posix":
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise KeyError_(f"{path} has mode {oct(mode)}; expected 0600 (chmod 600 {path})")


def generate_master_key(path: Path, force: bool = False) -> bytes:
    """Create a new 32-byte master key file."""
    key = os.urandom(MASTER_LEN)
    write_secret_file(path, key, force=force)
    return key


def load_master_key(path: Path | None, keyring_ref: str | None = None) -> bytes:
    """Load the master key from a 0600 file or (optionally) the OS keyring `service:user`."""
    if keyring_ref:
        try:
            import keyring  # type: ignore[import-not-found,unused-ignore]
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise KeyError_("keyring requested but not installed (pip install keyring)") from exc
        service, _, user = keyring_ref.partition(":")
        value = keyring.get_password(service, user)  # pragma: no cover
        if not value:  # pragma: no cover
            raise KeyError_(f"no keyring entry for {keyring_ref}")
        return bytes.fromhex(value)  # pragma: no cover
    if path is None:
        raise KeyError_("no key configured: set TRIAGE_KEY_FILE or pass --key-file (run `triage keygen`)")
    if not path.exists():
        raise KeyError_(f"key file {path} not found (run `triage keygen --out {path}`)")
    check_key_file_mode(path)
    data = path.read_bytes()
    if len(data) != MASTER_LEN:
        raise KeyError_(f"{path}: expected {MASTER_LEN} raw bytes, got {len(data)}")
    return data


def harden_process() -> bool:
    """Linux: prctl(PR_SET_DUMPABLE, 0) so same-uid processes cannot read /proc/<pid>/environ|mem.

    Returns True when applied. Not applied on other platforms (see THREAT_MODEL.md).
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return bool(libc.prctl(4, 0, 0, 0, 0) == 0)  # 4 == PR_SET_DUMPABLE
    except OSError:  # pragma: no cover
        return False


class EpochKeys:
    """Encryption + pseudonymization keys for one retention epoch."""

    def __init__(self, epoch: str, secret: bytes) -> None:
        self.epoch = epoch
        self._fernet = _fernet(hkdf(secret, "epoch-enc"))
        self.pseudonym_key = hkdf(secret, "epoch-pseudonym")

    def encrypt(self, obj: Any) -> str:
        return self._fernet.encrypt(json.dumps(obj, sort_keys=True).encode()).decode()

    def decrypt(self, blob: str) -> Any:
        try:
            return json.loads(self._fernet.decrypt(blob.encode()))
        except InvalidToken as exc:
            raise DecryptError("blob cannot be decrypted with this epoch key") from exc


class Crypto:
    """Holds the master key and derives audit/wrap keys. Lives only in the main process."""

    def __init__(self, master: bytes) -> None:
        if len(master) != MASTER_LEN:
            raise KeyError_("master key must be 32 bytes")
        self._wrap = _fernet(hkdf(master, "wrap"))
        self._audit_enc = _fernet(hkdf(master, "audit-enc"))
        self.audit_mac_key = hkdf(master, "audit-mac")

    def wrap_secret(self, secret: bytes) -> bytes:
        return self._wrap.encrypt(secret)

    def unwrap_secret(self, blob: bytes) -> bytes:
        try:
            return self._wrap.decrypt(blob)
        except InvalidToken as exc:
            raise KeyError_("epoch secret cannot be unwrapped (wrong master key)") from exc

    def encrypt_audit(self, payload: Any) -> str:
        return self._audit_enc.encrypt(json.dumps(payload, sort_keys=True).encode()).decode()

    def decrypt_audit(self, blob: str) -> Any:
        try:
            return json.loads(self._audit_enc.decrypt(blob.encode()))
        except InvalidToken as exc:
            raise DecryptError("audit blob cannot be decrypted") from exc


def epoch_for(ts: float) -> str:
    """Retention epoch id: UTC calendar month, e.g. `2026-12`."""
    return time.strftime("%Y-%m", time.gmtime(ts))


def epoch_end(epoch: str) -> float:
    """Unix time of the first instant after the epoch (UTC)."""
    year, month = (int(x) for x in epoch.split("-"))
    year, month = (year + 1, 1) if month == 12 else (year, month + 1)
    return float(calendar.timegm((year, month, 1, 0, 0, 0)))


# ---- Ed25519 signing for audit checkpoints ----

def generate_signing_key(path: Path, force: bool = False) -> Ed25519PublicKey:
    """Write a private signing key (0600) to `path` and the public key to `path`+`.pub`."""
    priv = Ed25519PrivateKey.generate()
    raw = priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    write_secret_file(path, raw, force=force)
    pub = priv.public_key()
    pub_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    Path(str(path) + ".pub").write_text(pub_raw.hex() + "\n")
    return pub


def load_signing_key(path: Path) -> Ed25519PrivateKey:
    if not path.exists():
        raise KeyError_(f"signing key {path} not found")
    check_key_file_mode(path)
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def load_public_key(path: Path) -> Ed25519PublicKey:
    if not path.exists():
        raise KeyError_(f"public key {path} not found")
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(path.read_text().strip()))


def checkpoint_message(seq: int, head: str, ts: float) -> bytes:
    """Canonical byte string that checkpoints sign."""
    return f"secure-triage/checkpoint/v1|{seq}|{head}|{ts!r}".encode()


def sign_checkpoint(key: Ed25519PrivateKey, seq: int, head: str, ts: float) -> str:
    return key.sign(checkpoint_message(seq, head, ts)).hex()


def verify_checkpoint(pub: Ed25519PublicKey, seq: int, head: str, ts: float, sig_hex: str) -> bool:
    with contextlib.suppress(InvalidSignature, ValueError):
        pub.verify(bytes.fromhex(sig_hex), checkpoint_message(seq, head, ts))
        return True
    return False
