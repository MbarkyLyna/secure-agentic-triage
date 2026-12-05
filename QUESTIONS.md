# QUESTIONS.md: decisions taken by default (R9)

Format: question, default taken, how to reverse.

## B1: floor negation
- **Q:** "did not detect X" is ambiguous (X absent vs. the tool missed X). **Default:** negation, as the brief's must-negate list requires.
  **Reverse:** remove `_DETECT_VERB` handling in `floor.py::_NEG_VERB`; "did not detect lockbit" then becomes a hit.
- **Q:** the pre-existing test `test_floor_custom_config_and_ioc` asserted "no traffic to evil-domain.example" is negated, which
  used to rely on the broad negation. **Default:** kept the test unchanged and added existence nouns (`traffic|connection|request|query|activity|communication`
  plus `to|from|with`) to the narrow negator filler so it still passes. **Reverse:** drop those words from `_FILLER`; the test would then
  need to expect a hit (fail closed).
- **Q:** bare `c2` needs a context word within 40 chars. Negated bare mentions ("C2 not observed") are still reported as negated. **Default:** yes.

## B5: HTTP
- **Q:** `test_thin_json_mode_fallback_on_400` asserted `be.json_mode is False` after a 400, which is exactly the instance-poisoning bug.
  **Default:** changed the assertion to `is True` (the per-call downgrade is still tested). **Reverse:** not advisable.
- **Q:** the brief says "clear SystemExit" for bad config; `SystemExit(str)` exits 1. **Default:** `ConfigError`, caught in `cli.main`, prints the message and exits 2.
- **Q:** Retry-After cap and backoff cap. **Default:** 60 s each; default deadline = TRIAGE_CALL_TIMEOUT (120) - 10 s; a retry is skipped if less than 1 s + sleep remains.
- **Q:** an HTTP 200 with an invalid JSON body used to be retried; now it is not retryable. **Default:** non-retryable.

## Production controls (section 11)
- **Q:** shadow mode silences the sinks, so the existing subprocess end-to-end test (which asserts `runs/decisions/page_human.jsonl`) no longer passes by default.
  **Default:** the test now runs `--no-shadow` with `TRIAGE_ENABLE_AUTOCLOSE=1`; shadow behaviour has its own tests. Analysts read the shadow queue with `triage queue`.
- **Q:** `reveal` now needs `TRIAGE_REVEAL_ALLOWLIST`; three existing tests that called it were updated to create a 0600 allowlist file for the current user.
  The `--actor` flag stays a free label; the audited identity is `os_user`. This is access control by OS account, not authentication.
- **Q:** the kill switch (`TRIAGE_DISABLE_AUTOCLOSE=1`) is read as "nothing auto-closes", not "everything becomes human_queue": a page_human is never downgraded.
- **Q:** `--no-shadow` needs `TRIAGE_ENABLE_AUTOCLOSE=1` as a deliberate second step; shadow is the default for `triage run` (not for `triage eval`, which is synthetic).
- **Q:** H1 default `TRIAGE_AUTOCLOSE_CATEGORIES=benign,reconnaissance,brute_force,policy_violation`; the impact on auto-close rate is NOT measured (needs a live run, R1).
