# Changelog

All notable changes, by task ID (see AGENT_REPORT.md for status and commits).

## Unreleased
### Fixed
- B1 floor negation narrowed; prevention failures ("did not block X") are hits; bare `c2` needs context.
- B2 anonymizer linear-time (anchored, bounded patterns; sweep overlap check), off the event loop, `TRIAGE_MAX_RAW_CHARS`.
- B3 truncation after pseudonymization, never inside a token.
- B4 per-line input rejects (`rejects.jsonl`), per-alert error isolation, exit code 3.
- B5 retry classification, Retry-After + jitter, per-call json_mode downgrade, call deadline, no redirects, URL policy, 2 MiB response cap.
- B6 config validation (`ConfigError`, exit 2).
- B7 `reveal` restores text exactly (vault v2; v1 still readable).
- B8 duplicate-id race, `empty_alert` is not a failure, read-only public verify.
- H3 purge destroys bytes (secure_delete, WAL checkpoint, VACUUM) and reports `scrubbed`.
- `triage keygen` on an existing key no longer prints a traceback.
### Added
- H2 LLM broker: for `thin` the API key and network stay in the parent; container workers run `--network none`.
- H1 category-aware auto-close (`TRIAGE_AUTOCLOSE_CATEGORIES`).
- H4 private sink files (0700/0600), timestamp-signed webhooks.
- Section 11: shadow mode (default for `triage run`), `triage shadow-report`, kill switch `TRIAGE_DISABLE_AUTOCLOSE`, reveal allowlist `TRIAGE_REVEAL_ALLOWLIST`, `scripts/gate_check.py`, `docs/PRODUCTION_GATE.md`, `HUMAN_TODO.md`.
- T0.1 `uv.lock`; T0.4 coverage tests; T0.5 CI hardening and quickstart job.
### Not done
- H5, O1 to O5, E1 to E5, housekeeping (pyproject metadata, SECURITY/LICENSE placeholders): see AGENT_REPORT.md.
