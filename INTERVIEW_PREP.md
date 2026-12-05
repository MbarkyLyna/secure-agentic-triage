# Interview prep

Honest answers backed by files in this repo. Anything needing a live model is marked **PENDING LIVE RUN**: do not quote a number for it until `results/` contains a valid run.

## Demo in 5 minutes
```bash
uv run triage keygen --out ./key.bin && export TRIAGE_KEY_FILE=./key.bin TRIAGE_DB=./triage.db
uv run triage eval --n 120           # point at: MOCK banner, per-layer injection table, exit 0
uv run triage queue --decision page_human --limit 3     # pseudonymized view: tokens, no names
uv run triage reveal --id A0001 --reason "interview demo"   # identities back, audit entry written
uv run triage verify --anchor anchors/eval-$(date +%F).jsonl   # audit OK
sqlite3 triage.db "UPDATE audit SET event='x' WHERE seq=3"; uv run triage verify; echo $?   # FAILED, exit 1
uv run pytest tests/test_policy.py -q   # the 1,728-case truth table behind "auto_close needs every condition"
```
Say plainly: no LLM has been evaluated yet; mock numbers are plumbing.

## 1. Show me a real result: accuracy, miss rate, data, interval?
**PENDING LIVE RUN.** I have none, and I will not quote mock numbers. What exists: a pipeline that refuses to print headlines when more than 1% of alerts hit an agent failure (`eval/run.py`, `test_eval_refuses_when_agents_fail`), and deterministic-layer measurements in `EVALUATION.md` (detector recall 73/73 with 2/65 false positives on my own fixtures; those are optimistic). The planned run is `--n 600 --repeats 3` with at least 380 high/critical rows so a zero-miss result bounds the miss rate near 1% (Wilson, n=381).

## 2. How do you know the test set isn't testing your own rules?
I don't fully. Templates, labels, baseline rules and detectors share one author (`EVALUATION.md` Limitations). Mitigations: 20 `dev` / 32 `test` template families with a unit test that fails on overlap (`test_dev_test_split_disjoint_and_complete`), hard negatives/positives per family, and real-data adapters (Splunk attack_data, CICIDS2017, EVTX) with my explicit label mapping. Those adapters ran only on tiny fixtures; real-dataset results are a `TODO_HUMAN.md` item. Rows within a family are correlated, so intervals are optimistic; paired comparisons use a family-cluster bootstrap.

## 3. Both the triage agent and the verifier are prompt-injected: what then? What does each layer add?
Layers: guard prompt + nonce fence, verifier with a different prompt that also receives the detector report, deterministic detector (never auto-close, severity >= high), floor, policy. Per-layer ablation exists (`eval` injection table) but its LLM numbers are **PENDING LIVE RUN**. Known residual: fooled triage + rubber-stamp verifier + a payload the detector cannot see still auto-closes; a test demonstrates it (`test_documented_residual_risk_undetected_injection_still_closes`). The detector is evadable (URL-encoded payloads are largely missed on the generated benchmark).

## 4. What does your isolation protect against?
Process mode protects against accidents: the master key is absent from the worker environment, hangs and crashes are killed and respawned. Observed red-team (`THREAT_MODEL.md`): a malicious same-uid worker could read the key file, open the DB, write outside its tmp and connect anywhere. Container mode removes file/key/DB access by construction but has **no allowlisted egress**, so a compromised worker can still send the API key and the pseudonymized alert out; the container test is written but unrun here (no Docker). What a worker legitimately shares: the pseudonymized alert and the API key.

## 5. Why not a thin client instead of CrewAI + AutoGen?
The workload is two single-shot prompts; the frameworks' roles/crews/group chat are unused. The default is a 141-line stdlib HTTP client; adapters (51 and 54 lines) exist to show the interface is swappable (`docs/adr/0001`). The measured same-model comparison (accuracy, latency, tokens, install size) is **PENDING LIVE RUN**; I have not shown the frameworks cost accuracy, only that they add nothing functional I use.

## 6. Why two virtualenvs?
The original repo assumed CrewAI and AutoGen could not coexist and shipped a 994 MB Windows venv; its `py_for()` then picked a `Scripts/python.exe` on Linux. I could not reproduce or refute the conflict (no network in my environment); the ADR records that and the exact `uv lock` command to settle it. What I changed regardless: no venvs in the repo, `TRIAGE_VERIFIER_PYTHON` for an optional split, interpreter paths chosen by `os.name` (`tests/test_sandbox.py`).

## 7. Why is pseudonymized data still personal data? Hosted model = processor? DPIA? Transfers?
Because the key holder can re-identify, so Recital 26 treats it as personal data; free-text names the regexes miss are plain personal data. A hosted provider that processes the pseudonymized alerts on my behalf is a processor: that needs a DPA, a transfer assessment if outside the EEA, and a DPIA for the use case. `LLM_LOCAL_ONLY=1` refuses non-loopback endpoints. None of this is provided by the code; `THREAT_MODEL.md` lists the residual obligations.

## 8. Who holds the keys? Can an insider rewrite the audit chain?
The main process, from a 0600 file or keyring. An insider with the master key can recompute the HMAC chain (observed: undetected without anchors). Signed Ed25519 checkpoints need a separate private key; with an external anchor they bound truncation and rewrites back to the anchor, and nothing after it. If the insider holds both keys they can forge. Matrix: `THREAT_MODEL.md`, tests `tests/test_audit.py`.

## 9. Cost model for a missed critical vs an extra escalation? Sensitivity?
Defaults (assumptions, not measurements): missed critical 100, missed high 50, missed medium 5, high/critical queued instead of paged 10, unnecessary queue 1, unnecessary page 2 (`eval/metrics.py`). Sensitivity across `default`, `safety_heavy` (1000/500/20/50/1/2) and `analyst_time_heavy` (50/25/2/5/3/10) is in every report. Per-system cost numbers are **PENDING LIVE RUN**.

## 10. Latency, cost, throughput at 10k alerts/day?
**PENDING LIVE RUN.** The harness measures a sequential latency pass (nearest-rank percentiles with n) and a concurrent throughput pass with rate-limit counts, plus token usage; `EVALUATION.md` gives the capacity formula. 10,000/day is about 7 alerts/minute on average, so the answer hinges on measured per-call latency, provider rate limits and the fraction verified.

## 11. How do analysts re-identify, who is allowed, how is it audited?
`triage reveal --id X --reason "..."` decrypts the vault for one alert; the audit event (actor, reason, id) is written before data is returned, an empty reason is refused, and a purged epoch fails cleanly (`tests/test_reveal_sinks_cli.py`). Authorization is not implemented: the actor name is self-asserted, and anyone with the master key can read the vault directly. Real use needs OS-level access control around the key file and review of reveal events.

## 12. Why does the verifier run only where it does? A "medium" that is really "high"?
It runs for every would-be auto-close, low-confidence alerts, and a seeded 5% sample of confident mediums (`policy.verification_reasons`). Confident mediums outside the sample are never challenged: that blind spot is real. `eval` reports the under-triage rate for exactly that unverified-medium population with a Wilson interval; the number is **PENDING LIVE RUN**. Raising `TRIAGE_AUDIT_SAMPLE` trades cost for coverage.

## 13. What did pseudonymization cost in accuracy?
**PENDING LIVE RUN.** The `full_no_anonymization` system is computed from the same alerts, with a paired bootstrap and McNemar test against `full`, so the cost (or absence of one) will come with an interval. Synthetic data only; real alerts may carry more identifier-dependent signal.

## 14. Three biggest weaknesses right now
1. No LLM has been evaluated; every quality claim is unmeasured, and the data are synthetic and author-labelled.
2. Workers can exfiltrate the API key and pseudonymized alerts: no egress allowlist, and process mode is not a boundary; container mode is untested here.
3. Pseudonymization and injection detection are regex heuristics: bare names and typo'd context keywords leak (15/332 typo rows in the leak test), and URL-encoded injections slip through.

## 15. Next month
Run the live evaluation on two models with repeats; run the real-dataset adapters; add an egress-allowlisting proxy and run the container red-team; second labeller for kappa; HMAC/encrypt ids and timestamps; authenticated `reveal`; measure Presidio recall; measure the CrewAI/AutoGen comparison and settle the venv question.
