# secure-agentic-triage

A reference implementation and evaluation harness for LLM-assisted SIEM alert triage: alerts are pseudonymized, triaged by one model call, challenged by a second differently-prompted call, checked by deterministic detectors, and routed to `auto_close | human_queue | page_human`. Records are stored encrypted per retention epoch and every decision is written to an HMAC-chained, Ed25519-checkpointed audit log.

> **Status: NOT ready for real alerts.** Engineering fixes are in and tested offline, but there is **no measured model result** and the production gate is closed: see [`docs/PRODUCTION_GATE.md`](docs/PRODUCTION_GATE.md) and run `python scripts/gate_check.py`. The headline results table below is **PENDING LIVE RUN** (needs `LLM_API_KEY`). `triage run` is in shadow mode by default (never auto-closes). Nothing here is a production product or a compliance claim. Read `THREAT_MODEL.md` before trusting any control.

```mermaid
flowchart LR
  A[alert JSONL] --> S[sanitize + length cap]
  S --> D[injection detector + floor<br/>on raw text, main process]
  S --> P[pseudonymize<br/>HMAC tokens, epoch key]
  P --> W1[triage worker]
  W1 --> W2[verifier worker<br/>different prompt/model]
  D --> Q[policy.decide]
  W1 --> Q
  W2 --> Q
  Q --> R[auto_close / human_queue / page_human]
  R --> E[(encrypted SQLite<br/>records + vault)]
  R --> L[(audit chain + signed checkpoints)]
  R --> K[sinks: jsonl / webhook / stdout]
```

## Quickstart (mock mode, no key needed)

```bash
uv sync --frozen                          # uv.lock is committed (or: pip install -e .)
uv run triage keygen --out ./key.bin      # master key (0600) + Ed25519 signing key
export TRIAGE_KEY_FILE=./key.bin TRIAGE_DB=./triage.db
uv run triage eval --n 120                # MOCK banner; exit 0; writes anchors/ + runs/eval-mock/
uv run triage verify --anchor anchors/eval-$(date +%F).jsonl
whoami > ./reveal-allow.txt && chmod 600 ./reveal-allow.txt && export TRIAGE_REVEAL_ALLOWLIST=./reveal-allow.txt  # who may reveal (OS account, not authentication)
uv run triage reveal --id A0001 --reason "demo"   # audited re-identification
uv run triage queue --decision page_human --limit 5
```
Live: `LLM_API_KEY=... uv run triage models`, then `uv run triage eval --n 600 --repeats 3 --model <id>` (see `TODO_HUMAN.md`).

## What is real, mock, synthetic

| thing | status |
|---|---|
| Pipeline, policy, anonymizer, crypto, audit, store, sinks, CLI, worker pool | real code, tested offline (177 tests; 2 skipped without Docker / key) |
| LLM calls | **never exercised against a real model yet**; tests use a local fake HTTP endpoint and deterministic fakes |
| Evaluation data | **synthetic** (52 template families, one author); real-data adapters exist, run only on tiny fixtures |
| Mock eval numbers | plumbing checks only, never model results |
| Container mode, Windows, CI, ruff, mypy, coverage gate | written, **not run** in the authoring environment (`TODO_HUMAN.md`) |

## Controls and their limits (details: `THREAT_MODEL.md`)

| control | what it does | what it does not do |
|---|---|---|
| Policy (`policy.py`) | auto-close only if triage low, confident, verifier agreed on the same category, no floor hit, no injection indicator, no agent failure (exhaustively tested) | it cannot help if the model, the verifier and every detector all miss |
| Injection detector | deterministic heuristic; flagged => never auto-close, severity >= high | evadable (see EVALUATION.md); not "prevention" |
| Floor | config-driven indicators (ransomware, vssadmin, mimikatz, C2, ...) force critical; negated mentions only block auto-close; negation is narrow ("no X detected", "X not detected", "false positive: X"), anything ambiguous or any prevention failure ("did not block X") is a hit | only what is listed; English only; "did not detect X" is read as negation |
| Pseudonymization | regex tokens (HMAC, 64-bit) for IPs, hosts, users, emails, ... | free-text names and unlabelled identifiers leak; pseudonymized data is still personal data |
| Worker separation | scrubbed env, timeouts, kill/respawn; container mode adds read-only/no-caps/no-mounts | process mode is **not** a security boundary; no allowlisted egress; API key lives in the worker |
| Audit log | HMAC chain + signed checkpoints + external anchors | an attacker holding both keys on the host can still forge; truncation is caught only against an external anchor |
| Crypto-shredding | per-month epoch keys; `purge` destroys them | linkable/re-identifiable while the epoch key exists |

## Headline results

**PENDING LIVE RUN.** See `EVALUATION.md` (it also contains the measured deterministic-layer results: detector recall/FP, PII recall, leak test, isolation and audit tamper tables).

## Docs
`ARCHITECTURE.md` · `THREAT_MODEL.md` · `EVALUATION.md` · `INTERVIEW_PREP.md` · `docs/adr/` · `docs/TRACEABILITY.md` · `docs/legacy/` (reproduced bugs in the original `triage.py`) · `TODO_HUMAN.md` · `SECURITY.md` · `eval/labels.md`

## Agent frameworks
The default backend is a direct OpenAI-compatible HTTP client (`agents/thin.py`). CrewAI and AutoGen adapters (`pip install secure-triage[crewai]`, `[autogen]`) implement the same interface to show interchangeability; for this workload (two single-shot prompts) the frameworks add orchestration that is not used. A measured comparison is **PENDING** (`docs/adr/0001-agent-frameworks.md`).
