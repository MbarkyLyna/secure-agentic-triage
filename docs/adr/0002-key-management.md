# ADR 0002: key management and erasure

Status: accepted.

## Decision
* Master key: 32 random bytes in a mode-0600 file (`TRIAGE_KEY_FILE`) or the OS keyring (`TRIAGE_KEYRING=service:user`, optional extra). Never an inherited environment variable. The parent calls `prctl(PR_SET_DUMPABLE, 0)` on Linux so same-uid, non-root processes cannot read `/proc/<pid>/environ|mem`; root is unaffected; there is no Windows equivalent.
* Sub-keys: HKDF-SHA256 with distinct `info` labels (`wrap`, `audit-enc`, `audit-mac`; per epoch `epoch-enc`, `epoch-pseudonym`). The legacy `sha256(prefix+key)` derivation is gone.
* Epochs: UTC calendar month. Each epoch gets a random 32-byte secret, stored Fernet-wrapped by the `wrap` key in `epochs`. Records and vault entries are encrypted under that epoch's key; pseudonym tokens are HMACs under that epoch's pseudonym key.
* `purge --days N` deletes epoch secrets and rows for epochs that ended more than N days ago. Afterwards the blobs cannot be decrypted and tokens cannot be recomputed (tested: `test_purge_then_decrypt_fails_and_current_epoch_intact`).
* Tokens are 64-bit HMAC prefixes; on a collision within a run the later value gets a longer token; the vault stores a list of surface forms per token.

## Consequences and honest limits
* "Deleting the vault" alone does not unlink data: anyone with the epoch key can recompute tokens from guessed identifiers. Destroying the epoch key is the mechanism, and its granularity is a month.
* While an epoch key exists, pseudonymized data is re-identifiable by its holder, so Recital 26 applies.
* Backups taken before a purge still contain the old wrapped keys and blobs.
* No key rotation, escrow, or HSM support. The audit MAC key is derived from the master key, so a master-key holder can recompute the audit chain (ADR 0003).

## Addendum (H3): what purge proves, and the stronger option

`triage purge` now checkpoints the WAL, vacuums, and runs with `secure_delete=ON`; `tests/test_h3_purge_destroys.py` scans the raw `.db` and `-wal` bytes and finds neither the destroyed ciphertext nor the wrapped epoch secret. That is all it proves. Shredding is only as strong as master-key custody plus backup policy: any copy of the database made before the purge (backup, snapshot, replica) still holds the wrapped secret, and the long-lived master key unwraps it. The test does not cover filesystem snapshots or SSD wear levelling.

The stronger option, not implemented: keep epoch secrets in a separate keyring or KMS entry (not wrapped by the long-lived master key inside the database) and delete that entry at purge time. Then a pre-purge database copy is useless without the deleted entry. Cost: an extra availability dependency and a key-custody procedure.
