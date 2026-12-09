# secure-agentic-triage

LLM-assisted triage for SIEM alerts, built so that every automated decision can be audited.

Alerts are pseudonymized before any model sees them, assessed by a triage model, challenged by an independent verifier, checked by deterministic safety rules, and routed to **auto-close**, **human queue** or **page a human**. Every decision is stored encrypted and recorded in a tamper-evident audit log.

> Research prototype, evaluated on synthetic data. Runs in shadow mode by default: it records what it would decide and never closes an alert on its own.

## Highlights

- **Privacy first.** IPs, hosts, users, emails, IBANs, phone numbers and credentials are replaced with keyed tokens before any model call; re-identification is exact, access-controlled and audited.
- **No single point of trust.** A triage model and an independent verifier must agree before anything is auto-closed.
- **Deterministic safety floor.** Ransomware, credential dumping, command-and-control and similar indicators force a critical rating regardless of the model's answer.
- **Prompt-injection aware.** Manipulated alerts are detected, flagged and never auto-closed.
- **Provable history.** HMAC-chained audit log with signed checkpoints; per-month encryption keys with verified key destruction.
- **Hardened execution.** The API key and network stay out of the worker process; redirects are refused, inputs are size-capped and one bad alert cannot take down a batch.
- **Operational controls.** Shadow mode with an analyst comparison report, an instant kill switch for auto-close, signed webhooks and rate limiting for model providers.

## How it works

```mermaid
flowchart LR
  A[alerts JSONL] --> S[sanitize + size cap]
  S --> D[injection detector + safety floor]
  S --> P[pseudonymize]
  P --> T[triage model]
  T --> V[independent verifier]
  D --> Q[policy]
  T --> Q
  V --> Q
  Q --> R[auto-close / human queue / page human]
  R --> E[(encrypted store)]
  R --> L[(audit log)]
  R --> K[sinks: files, webhook]
```

## Quickstart

```bash
pip install -e .
triage keygen --out ./key.bin
export TRIAGE_KEY_FILE=./key.bin TRIAGE_DB=./triage.db
triage eval --n 120                # demo with a built-in keyword stand-in for the model
triage anchor --out anchors/demo.jsonl
triage verify --anchor anchors/demo.jsonl
triage queue --decision page_human --limit 5
```

With a model: set `LLM_API_KEY` and `LLM_BASE_URL`, list models with `triage models`, then run `triage eval --n 600 --repeats 3 --model <id>`. Use `--rpm 12` on rate-limited tiers.

Requires Python 3.11+. Linux, macOS and Windows.

## Tech

Python, SQLite, `cryptography` (HMAC, Fernet, Ed25519), asyncio, pytest, ruff, mypy (strict). 
Currently benchmarking the native Python orchestration against agent-based approaches (CrewAI and AutoGen) to determine whether multi-agent frameworks provide measurable improvements in accuracy, reliability, and performance. A detailed evaluation benchmark and comparative results will be published shortly.

## Documentation

[Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Evaluation](EVALUATION.md) · [Design decisions](docs/adr)

## Roadmap

Live-model evaluation across several models, an analyst shadow pilot on real traffic, agent-framework comparison, container-mode validation and CI hardening.
