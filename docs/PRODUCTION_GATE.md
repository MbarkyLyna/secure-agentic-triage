# Production gate

This project is **not** cleared for real alerts. `python scripts/gate_check.py` exits non-zero unless every item below holds. Do not remove or weaken it.

| # | Item | How it is checked |
|---|---|---|
| 1 | Tests pass, coverage >= 85 % measured | the script runs the suite with coverage |
| 2 | Verified defects B1 to B7 closed with regression tests | regression test files must exist (and run in item 1) |
| 3 | H2 broker active for `thin`: `LLM_API_KEY` absent from the worker env | test `test_brokered_worker_env_has_no_key_and_no_url` |
| 4 | H3: purge leaves no wrapped secret or ciphertext in `.db`/`-wal` | test `test_purge_leaves_no_ciphertext_or_wrapped_key_on_disk` |
| 5 | A valid live evaluation exists in `results/` (>= 2 models, agent failure rate <= 1 %), README table filled by `eval.report` | JSON in `results/` plus no `PENDING LIVE RUN` in the README |
| 6 | `LLM_LOCAL_ONLY=1` or a signed-off hosted-provider decision | sign-off line |
| 7 | `reveal` is not self-asserted: `TRIAGE_REVEAL_ALLOWLIST` (OS usernames, 0600 file) | code + test; this is access control by OS account, **not** authentication |
| 8 | Shadow-mode comparison (model vs analysts): >= 200 alerts, zero model-closed/analyst-escalated, reviewed | `results/shadow-report.json` plus sign-off line |
| 9 | Auto-close kill switch `TRIAGE_DISABLE_AUTOCLOSE=1` | test |
| H | Human obligations: data-owner permission, DPIA/DPA, retention, reveal governance, incident procedure, CI green on main | sign-off lines in `HUMAN_TODO.md` |

Defaults that protect you: `triage run` is in **shadow mode** (records what it would decide, never auto-closes, emits nothing to sinks). Turning auto-close on needs `--no-shadow` **and** `TRIAGE_ENABLE_AUTOCLOSE=1`.

What the gate cannot tell you: whether the model is good. Items 5 and 8 are the only evidence about that, and both need a human to run them.
