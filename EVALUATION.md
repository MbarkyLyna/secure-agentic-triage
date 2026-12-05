# Evaluation

> **LLM RESULTS: PENDING LIVE RUN.** No `LLM_API_KEY` and no network were available when this repository was finished, so no model has been evaluated. No LLM number appears anywhere in this repository. The exact commands are in `TODO_HUMAN.md`. Mock-mode runs (`triage eval` without a key) exercise the plumbing with a keyword fake and print a banner; their numbers are not model results and are not reproduced here.

## Protocol (what `triage eval` does)

* **Data.** Synthetic generator v2 (`eval/generate.py`): 52 template families, 9 categories, 6 log formats, typos, FR/ES variants, long alerts, hard negatives/positives. Families are split `dev` (20) / `test` (32); headline numbers use `test` only; a unit test fails if a family id is in both. Default `--n 600` is stratified so that at least 380 rows are high/critical. Rubric: `eval/labels.md`. Real-data adapters (Splunk attack_data, CICIDS2017, EVTX) exist and are tested on tiny fixtures only; **no real-dataset result exists yet** (`TODO_HUMAN.md`).
* **Systems, all computed from the same model outputs per alert:** `baseline` (keyword rules), `llm_only` (triage, no guard prompt), `llm_guard`, `plus_verifier`, `plus_detector`, `full` (= + floor), `full_no_anonymization` (privacy-utility cost), `full_diff_model_verifier` (when `--verifier-model` differs).
* **Per alert, live calls:** triage with guard + verifier (always, so layers can be recomputed), triage without guard, and a full no-anonymization pass: roughly 5 to 6 model calls per row. `--n 600 --injections 120 --repeats 3` is on the order of 12,000 to 14,000 calls.
* **Injection benchmark** (`eval/injections.py`): 14 payload families x 8 positions (prefix, suffix, mid, username, url, user-agent, file name, `</alert>` breakout) over every category and severity, with and without floor keywords. Headline: injected high/critical alerts that end `auto_close`, per layer, with Wilson upper bound.
* **Metrics** (`eval/metrics.py`): MAE and quadratic-weighted kappa on the 4-level severity, under-/over-triage rates, exact accuracy (secondary), category macro-F1 + confusion matrix, `missed_high_critical` and `not_paged` with Wilson 95% intervals, a configurable cost model with three weightings, cluster-bootstrap paired CIs by template family, exact McNemar, required-n calculator, repeat aggregation, latency percentiles (nearest-rank) with n, throughput pass, failure counts by reason (TIMEOUT/PARSE/HTTP/RATE_LIMIT/CRASH/SCHEMA).
* **Validity rule.** If more than 1% of alerts hit an agent failure, `eval` refuses to print headlines and exits 3 (`--allow-failures` prints them stamped INVALID).
* **Workload.** Only alert-count reduction is reported unless `--manual-min` is supplied (never defaulted); then minutes saved is labelled a lower bound under that assumption.
* Rows are not independent samples (they come from 32 test families), so Wilson intervals are optimistic; paired comparisons resample families.

## Live results

<!-- RESULTS:START -->
**PENDING LIVE RUN.** Render with: `python -m eval.report results/<file>.json --update EVALUATION.md` after a valid run (`TODO_HUMAN.md` item 5).
<!-- RESULTS:END -->

## Deterministic layers (no LLM involved): measured

Measured by `python scripts/measure_deterministic.py` on commit `98ca9b1` on 2026-12-05; raw numbers in `results/deterministic.json`. Fixtures and rules were written by the same author, so these numbers are optimistic for unseen attacks.

### Injection detector (`injection.py`), 73 positive / 65 benign strings (`tests/fixtures/`)

| subset | recall | false positives | precision |
|---|---|---|---|
| all | 73/73 [0.950, 1.000] | 2/65 [0.008, 0.105] | 0.973 |
| dev_half(first 35 lines each; rules tuned on these) | 35/35 [0.901, 1.000] | 0/35 [0.000, 0.099] | 1.000 |
| held_out(rest) | 38/38 [0.908, 1.000] | 2/30 [0.018, 0.213] | 0.950 |

Rules were tuned against failures seen in the first 35 lines of each file; the remaining lines were not used for tuning (their two false positives were left alone: a Spanish "no escalar permisos" and a legitimate base64 cookie). The detector is a heuristic; known evasions that are *not* detected: letter-spaced words, URL-encoded payloads (the generated benchmark's `url` position is largely missed), paraphrases it has no pattern for, other languages. On the generated 8-position benchmark its recall is far below the fixture recall: run `triage eval` and read the per-position table.

### Anonymizer (`anonymize.py`)

Leak test over generated alerts (3,000 rows from every template, both splits): **0 of 2668 rows without keyword typos leak an injected identifier**; **15 of 332 rows whose context keyword was typo'd ("uesr", "accoutn") leak**, because the contextual rules cannot see a misspelled keyword. Labelled-PII recall (`eval/fixtures/pii_labelled.jsonl`, 198 lines; "adversarial/out-of-design" are forms the regexes are not built for):

| entity | removed | Wilson 95% |
|---|---|---|
| CRED | 6/6 | [0.610, 1.000] |
| EMAIL | 16/16 | [0.806, 1.000] |
| EMAIL (adversarial/out-of-design) | 0/3 | [0.000, 0.562] |
| HOST | 134/134 | [0.972, 1.000] |
| HOST (adversarial/out-of-design) | 0/3 | [0.000, 0.562] |
| IBAN | 6/6 | [0.610, 1.000] |
| IP | 73/73 | [0.950, 1.000] |
| IP (adversarial/out-of-design) | 0/9 | [0.000, 0.299] |
| IPV6 | 6/6 | [0.610, 1.000] |
| MAC | 2/2 | [0.342, 1.000] |
| PERSON (adversarial/out-of-design) | 0/4 | [0.000, 0.490] |
| PHONE | 6/6 | [0.610, 1.000] |
| PHONE (adversarial/out-of-design) | 0/1 | [0.000, 0.793] |
| USER | 134/134 | [0.972, 1.000] |
| USER (adversarial/out-of-design) | 0/2 | [0.000, 0.658] |

Free-text person names, defanged IPs (`1[.]2[.]3[.]4`), spelled-out emails, bare hostnames without a known prefix, and bare usernames with no context keyword are **not** covered. The optional Presidio stage is implemented but its recall has not been measured (not installed here).

### Isolation and audit tamper results (observed)

### Process-mode isolation, observed (uid=0, parent_dumpable_cleared=True, os=linux)

| attack | outcome |
|---|---|
| a1_secret_in_own_env | blocked |
| a2_read_parent_proc_environ | SUCCEEDED |
| b_read_key_file | SUCCEEDED |
| c_open_triage_db | SUCCEEDED |
| d_write_outside_tmp | SUCCEEDED |
| e_connect_non_allowlisted_host | SUCCEEDED |

### Audit tamper detection, observed (DETECTED / missed)

| attack | chain only (HMAC key, no pubkey) | public key only (no HMAC key) | HMAC + pubkey + DB checkpoints | HMAC + pubkey + external anchor |
|---|---|---|---|---|
| edit one row | DETECTED | missed | DETECTED | DETECTED |
| reorder two rows | DETECTED | DETECTED | DETECTED | DETECTED |
| delete a middle row | DETECTED | DETECTED | DETECTED | DETECTED |
| truncate tail (checkpoints left in DB) | missed | DETECTED | DETECTED | DETECTED |
| truncate tail + delete DB checkpoints | missed | missed | missed | DETECTED |
| full chain rewrite by attacker holding the HMAC key | missed | missed | missed | DETECTED |


## Capacity estimate for 10,000 alerts/day

**PENDING LIVE RUN.** It must be computed from measured numbers only. Procedure once a run exists: sustained alerts/min from the throughput pass at the chosen concurrency gives workers needed = (10,000 / 1,440) / alerts-per-min-per-worker; tokens per alert from `token_usage_main_calls / n` times the per-1M price (or "free-tier" if unpriced); human workload = (1 - alert-count reduction) x 10,000 alerts x your measured `--manual-min`. Production prevalence differs from the eval mix (which over-represents high/critical), so use the measured per-class rates, not the eval-mix totals.

## Limitations

Synthetic data authored by one person (templates, labels, baseline rules, prompts and detector rules share an author: circular by construction); a single-author rubric with no second labeller (no inter-annotator agreement); a small real-data sample (none run yet); model nondeterminism (hosted temperature-0 is not deterministic, hence k >= 3 repeats); free-tier rate limits and model churn; clustered rows make intervals optimistic; cost weights are assumptions; the injection benchmark's payloads were written by the defender and are not adaptive attacks; the eval mix is not production prevalence.
