# Architecture

## Module map (`src/secure_triage/`)

| module | role |
|---|---|
| `cli.py` | commands: `keygen run eval verify anchor purge reveal queue models` |
| `config.py` | `Settings` from environment (key file path, endpoint, models, thresholds) |
| `models.py` | `Severity`, `Decision`, `FailureReason`, `TriageResult`, `VerifyResult`, `Alert` |
| `pipeline.py` | `Pipeline.assess` (detect, anonymize, call agents, decide) and `process/persist/run` |
| `policy.py` | pure `decide()`, `verification_reasons()`, seeded `sampled()`, `simple_decision()` for ablations |
| `injection.py`, `floor.py`, `floor.toml`, `textnorm.py` | deterministic detectors on normalized text |
| `anonymize.py` | ordered regex rules with priority, HMAC tokens, vault lists, optional Presidio hook |
| `prompts.py`, `parsing.py` | nonce-fenced/escaped prompts; balanced-brace JSON extraction + strict schemas |
| `crypto.py` | key file, HKDF sub-keys, epoch keys, Ed25519 checkpoints, `prctl` hardening |
| `store.py`, `audit.py`, `reveal.py`, `sinks.py` | encrypted SQLite (WAL), audit chain, audited re-identification, decision outputs |
| `agents/` | `base.py` protocol; `thin.py` (default), `crewai_backend.py`, `autogen_backend.py`, `mock.py`, `worker.py` |
| `sandbox/` | `process.py` worker pool (scrubbed env); `container.py` docker command builder |
| `eval/` (repo root) | generator, injection benchmark, metrics, orchestrator, report, adapters |

Not in the original layout, added for clarity: `prompts.py`, `parsing.py`, `textnorm.py`, `floor.toml`.

## One alert

```mermaid
sequenceDiagram
  participant C as CLI/pipeline (holds keys)
  participant W1 as triage worker
  participant W2 as verifier worker
  participant DB as SQLite
  C->>C: sanitize, cap length, detect injection + floor on raw text
  C->>C: pseudonymize with current epoch key
  C->>W1: fenced alert (no keys)
  W1-->>C: category, severity, confidence (or failure reason)
  alt would auto-close, low confidence, or sampled medium
    C->>W2: alert + triage verdict + injection report
    W2-->>C: agree, category, severity, reason (or failure)
  end
  C->>C: policy.decide
  C->>DB: one transaction: encrypted record + vault + audit entry
  C->>C: emit pseudonymized record to sinks
```

## Failure modes: every failure ends in escalation, never `auto_close`

| failure | result |
|---|---|
| triage timeout / parse / schema / HTTP / rate limit / crash | severity >= high, `page_human`, reason `triage_failure:<REASON>` |
| verifier failure | severity >= medium, `human_queue` or higher, `verifier_failure:<REASON>` |
| verifier disagrees or category differs | severity = max(triage, verifier, medium), at least `human_queue` |
| injection indicator | severity >= high, `page_human` |
| floor hit / negated floor mention | critical / at least medium, never auto-close |
| empty alert | `human_queue`, `empty_alert`, no model call |
| alert longer than `TRIAGE_MAX_RAW_CHARS` | cut to the raw cap (detectors and anonymizer see that); `oversize_input` blocks auto-close |
| alert longer than `TRIAGE_MAX_ALERT_CHARS` | model sees the cut text; detectors saw all of it; `truncated_input` blocks auto-close |
| binary/control characters | stripped before model and detectors |
| malformed input line | skipped; `rejects.jsonl` gets `{line_no, sha256_of_line, error}` (never the content), audit `input_rejected`; the rest of the batch is processed |
| unexpected exception for one alert | audit `process_error {id, exc_class}`, `human_queue` escalation with reason `pipeline_error:<Class>` to the sinks, NOT persisted (a re-run retries it); other alerts unaffected |
| SQLite locked | retried with backoff; then `StoreError` (nonzero exit), never a silent drop |
| sink failure | logged, counted, other sinks continue; webhook dead-letters |
| duplicate alert id | skipped (idempotent) |

## Verification policy (`policy.verification_reasons`)

The verifier runs for (a) every would-be `auto_close`, (b) confidence below the threshold, (c) a seeded 5% sample of confident `medium` alerts (`sha256(seed|id)`, so it is reproducible and the seed is a setting). It is skipped when the outcome is already >= high (injection, floor, triage failure). The under-triage rate of the *unverified* medium population is reported by `eval`.

## Configuration (environment)

| variable | default | meaning |
|---|---|---|
| `TRIAGE_KEY_FILE` | none | 32-byte master key file (0600); signing key is `<file>.ed25519`, public `<file>.ed25519.pub` |
| `TRIAGE_DB` | `triage.db` | SQLite path |
| `TRIAGE_OUT_DIR` | `runs` | sink output dir |
| `LLM_API_KEY`, `LLM_BASE_URL` | none, OpenRouter URL | endpoint; no key => mock mode with banner |
| `TRIAGE_MODEL`, `VERIFIER_MODEL` | none | model ids (verifier defaults to triage model) |
| `TRIAGE_VERIFIER_PYTHON` | current interpreter | interpreter for the verifier worker (split-venv option) |
| `LLM_LOCAL_ONLY=1` | off | refuse non-loopback endpoints |
| `TRIAGE_CONF_THRESHOLD` | 0.7 | confidence needed to auto-close |
| `TRIAGE_AUDIT_SAMPLE`, `TRIAGE_SAMPLE_SEED` | 0.05, 7 | medium-sample rate and seed |
| `TRIAGE_CALL_TIMEOUT` | 120 | per-call worker timeout (s) |
| `TRIAGE_MAX_ALERT_CHARS` | 8000 | cap sent to the model |
| `TRIAGE_RPM` | 0 | max model calls per minute across all workers (client-side limiter in the parent); 0 = unlimited; free tiers: try 12 |
| `TRIAGE_MAX_TOKENS` | 2048 | output token limit per call (256..8192); reasoning models may need more |
| `TRIAGE_MAX_RAW_CHARS` | 2000000 | hard cap before any processing; above it the alert is cut, `oversize_input` + `truncated_input` are added, never auto-close |
| `TRIAGE_CHECKPOINT_EVERY` | 100 | signed checkpoint cadence |
| `TRIAGE_FLOOR_CONFIG`, `TRIAGE_FLOOR_IOC` | packaged `floor.toml`, none | floor indicators / IOC list |
| `TRIAGE_WEBHOOK_SECRET` | none | HMAC secret for `--webhook` |
| `TRIAGE_DEBUG=1` | off | show worker stderr |

## Writing a sink (about 30 lines)

```python
class SplunkHecSink:
    def __init__(self, url: str, token: str) -> None: ...
    def emit(self, record: dict) -> None:  # record is pseudonymized: id, decision, severity, category, reasons, flags
        body = json.dumps({"event": record}).encode()
        req = urllib.request.Request(self.url, body, {"Authorization": f"Splunk {self.token}"})
        urllib.request.urlopen(req, timeout=10)
```
Register it by adding it to the `MultiSink` list in `cli._build_sink`. A failing sink is contained by `MultiSink`.


## Exit codes of `triage run`

`0` clean; `2` configuration/key/store error (fatal); `3` the run finished but at least one input line was rejected or one alert hit a per-alert error (see the summary JSON `rejected` / `errors`). `StoreError` stays fatal: if a decision cannot be persisted nothing is trusted.


## HTTP rules

All outbound HTTP (LLM, webhook, `triage models`) goes through `netutil.py`: https only (http only for loopback; anything else is a `ConfigError`, exit 2),
redirects are refused (urllib would forward `Authorization`), responses are capped at 2 MiB. `ThinBackend` retries only timeouts, connection errors and
408/425/429/500/502/503/504 with full-jitter backoff, honours `Retry-After` (seconds, capped at 60 s), stops at a per-call deadline (call timeout - 10 s),
and downgrades `response_format` per call only (never stored on the instance).


## Production controls

* **Shadow mode is the default for `triage run`.** Decisions, vault and audit are recorded with `shadow: true` and `would_have_decided`; an `auto_close` is replaced by `human_queue` (reason `shadow_mode`); sinks emit nothing. `--no-shadow` additionally requires `TRIAGE_ENABLE_AUTOCLOSE=1`. `triage shadow-report --analyst-file f.jsonl` compares the model's would-be decision with the analysts' and writes `results/shadow-report.json` (the dangerous cell is `model_closed_analyst_escalated`).
* **Kill switch:** `TRIAGE_DISABLE_AUTOCLOSE=1` removes `auto_close` from the possible outcomes (reason `autoclose_disabled`); pages are never downgraded.
* **Category-aware auto-close:** only `TRIAGE_AUTOCLOSE_CATEGORIES` (default `benign,reconnaissance,brute_force,policy_violation`) can auto-close; anything else gets `category_not_autoclosable`.
* **Config validation:** out-of-range or non-numeric values raise `ConfigError` (message names the variable and value, exit 2); a confidence threshold below 0.5 warns.
* **`reveal` access control:** `TRIAGE_REVEAL_ALLOWLIST` names a 0600 file (owned by the caller) with one OS username per line; the OS user must be listed. Refusals are audited as `reveal_denied`; granted reveals record `os_user`. This is access control by OS account, not authentication. On Windows only the user-name check applies (the 0600/owner checks are POSIX); restrict the allowlist file with `icacls FILE /inheritance:r /grant:r %USERNAME%:F`. If the OS user cannot be determined, `reveal` is refused.

## Pseudonymization order and the vault

The full (raw-capped) text is anonymized first; the anonymized text is then cut at the last whitespace at or before `TRIAGE_MAX_ALERT_CHARS` and never inside a `<KIND_hex>` token. Only vault entries that survive in the kept text are stored. Vault v2 is `{"v": 2, "map": {token: [original of every occurrence, in order]}}` so `reveal` restores the text exactly (tokens are case-folded for correlation, originals are not). v1 vaults (distinct forms, first form wins) are still read unchanged.


## Sinks

`JsonlSink` creates its directory `0700` and files `0600` (POSIX; on Windows restrict the directory with NTFS ACLs, the bits are not enforced). Webhooks POST with `X-Triage-Timestamp` (unix seconds) and `X-Triage-Signature: sha256=HMAC(secret, timestamp + "." + body)`. A receiver must (1) recompute the HMAC over the received timestamp and raw body and compare in constant time, (2) reject the request if `abs(now - timestamp) > 300 s`, and (3) optionally remember recent signatures to reject exact replays inside that window. Each retry is re-signed with a fresh timestamp.


For rate-limited providers `ThinBackend` waits 5 s, 10 s, 20 s ... (capped at 60 s, up to 6 retries, bounded by the per-call deadline) after a 429, `--rpm`/`TRIAGE_RPM` spaces calls up front, and `eval` prints the provider's status and message when preflight fails or a run is refused.
