# Traceability: finding -> status -> evidence

Commits: `ea27340` hygiene; `026e003` package, tests, eval harness; `98ca9b1` follow mode, eval anchors, price flags; final docs/CI commit is `HEAD`. Status vocabulary: fixed / mitigated / documented limitation / blocked-on-human. "Tests" were run with a local pytest stand-in (see TODO_HUMAN.md #2).

| Finding | Status | Evidence |
|---|---|---|
| F1 invalid live result | blocked-on-human (validity gate implemented) | `eval/run.py` refuses >1% failures; `test_eval_refuses_when_agents_fail`; live run in TODO_HUMAN #5 |
| F2 p95 < median | fixed | `docs/legacy/repro_output.txt` (reproduced); `tests/test_metrics_generate.py::test_percentiles_ordered`, `test_f2_two_sample_regression` |
| F3 no valid live run | blocked-on-human | EVALUATION.md says PENDING; TODO_HUMAN #5 |
| F4 labels only | fixed | `sinks.py`; `tests/test_reveal_sinks_cli.py` (jsonl/stdout/webhook retry/dead-letter), `triage queue`, `run` |
| F5 vault write-only | fixed | `reveal.py`; `test_reveal_*` |
| F6 zero tests | fixed | `tests/` (177 tests, 2 conditionally skipped) |
| F7 CI never ran | mitigated (written, not run) | `.github/workflows/ci.yml`, `live-eval.yml`, `scripts/ci_smoke.py` (run locally: passes) |
| F8 gitignore / tracked files | fixed | `.gitignore`; commit `ea27340`; repo contains no DB or venv |
| F9 verifier disagree -> auto_close | fixed | reproduced in `docs/legacy/`; `test_policy.py::test_exhaustive_truth_table` (1,728 combinations) |
| F10 USER leak | fixed | reproduced; `test_anonymize.py::test_f10_*`, `test_leak_every_template` (0/2,668 rows without keyword typos leak) |
| F11 rigged injection benchmark | fixed (benchmark); per-layer LLM numbers blocked | `eval/injections.py`; `test_injection_benchmark_has_no_floor_shortcut`; `test_fooled_triage_and_agreeing_verifier_*` |
| F12 py_for / shipped venv | fixed | venvs deleted (`ea27340`); `tests/test_sandbox.py` |
| F13 frameworks | mitigated | `agents/base.py`, `thin.py`, adapters; ADR 0001 (measured comparison blocked) |
| F14 verifier independence | mitigated | `prompts.verify_prompt`, `VERIFIER_MODEL`, `verifier_independence` in `eval/run.py`, `test_alt_verifier_recorded`; measurement blocked |
| F15 isolation | mitigated + documented limitation | `sandbox/`, `tests/test_isolation_redteam.py`, THREAT_MODEL.md observed table; no egress allowlist |
| F16 audit anchoring | mitigated + documented limitation | `audit.py`, ADR 0003, `tests/test_audit.py`, THREAT_MODEL matrix |
| F17 crypto hygiene / re-id | fixed + documented limitation | `crypto.py` HKDF, epochs, `test_crypto.py`, `test_forced_collision_loses_no_vault_entry`, ADR 0002 |
| F18 floor brittle | fixed (documented gaps) | `floor.py`/`floor.toml`; `tests/test_injection_floor.py` |
| F19 circular eval / labels / categories | mitigated | `eval/generate.py` (52 families, 9 categories), dev/test split test, `eval/labels.md`, adapters; limitations in EVALUATION.md; real-data runs blocked |
| F20 poor metric | fixed | `eval/metrics.py` (MAE, QWK, under/over-triage); `test_qwk_mae_f1` |
| F21 sample size | fixed (design); results blocked | `required_hc`, `required_n`; `test_default_n_has_enough_high_critical`, `test_required_n_for_one_percent` |
| F22 README / two venvs | mitigated; venv question unresolved | README, ADR 0001 (not reproduced, command given) |
| F23 readability | mitigated | package layout; typed code; ruff/mypy **not run**; a few functions exceed 40 lines (`assess` 43, eval orchestrators) |
| F24 compliance wording | fixed | THREAT_MODEL.md "Data-protection wording" table; no "compliant" claims |
| F25 unpinned deps | partially fixed (blocked-on-human) | upper-bounded ranges in `pyproject.toml`; `uv.lock` missing (TODO_HUMAN #1); `pip-audit` in CI |
| F26 fence breakout | fixed | reproduced; `test_parsing_prompts.py::test_breakout_is_escaped` |
| F27 greedy parse | fixed | reproduced; `test_parsing_prompts.py` (think-blocks, two objects, truncation, enums) |
| F28 verifier scope | fixed (policy); measurement blocked | `policy.verification_reasons`; `blind_spot` in `eval/run.py`; `test_verification_reasons_and_sampling` |
| F29 audit race | fixed | reproduced (chain broken at seq 41); `test_audit.py::test_concurrent_appends_no_fork` (8x50 = 400) |
| F30 scale / cost | mitigated; numbers blocked | worker pools, latency + throughput passes, token usage; capacity estimate PENDING |
| F31 plaintext metadata | documented limitation | THREAT_MODEL.md metadata list; no id-HMAC option |
| F32 minutes saved | fixed | `--manual-min` never defaulted; `test_eval_manual_min_is_labelled`, `test_eval_mock_smoke_with_assertions` |
