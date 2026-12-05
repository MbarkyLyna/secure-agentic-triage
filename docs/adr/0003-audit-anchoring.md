# ADR 0003: audit log and anchoring

Status: accepted.

## Decision
* Each entry is `HMAC(audit-mac, seq|prev|ts|event|blob)`; payloads are encrypted with the `audit-enc` key. Head read and insert happen in one `BEGIN IMMEDIATE` transaction (WAL), so concurrent writers cannot fork the chain (8 processes x 50 appends -> exactly 400 entries; the legacy code broke the chain at seq 41 in a similar race, see `docs/legacy/repro_output.txt`).
* Every N entries (default 100) and on `triage anchor`, `(seq, head, ts)` is signed with Ed25519 (private key in a separate file). Verification of signatures needs only the public key.
* `triage anchor --out <path|->` appends the signed checkpoint to a file (put it on another disk/host) or stdout (pipe to a remote log or `git notes` in a separate repository: not automated here). `triage verify --anchor <file>` checks every anchor is in the chain.

## What it guarantees (observed matrix in THREAT_MODEL.md)
| attack | chain (HMAC) | public key + DB checkpoints | external anchor |
|---|---|---|---|
| edit a row | caught | not seen without the HMAC key | caught |
| reorder / delete middle | caught | caught | caught |
| truncate tail, checkpoints left | missed | caught | caught |
| truncate tail + delete checkpoints | missed | missed | caught |
| rewrite whole chain (attacker has MAC key) | missed | missed | caught |

## What it does not guarantee
Entries after the newest anchor are unprotected against truncation; an attacker holding both the MAC key and the signing key can forge everything; `ts` is the host clock; `reveal` actor names are not authenticated.
