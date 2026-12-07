# ADR 0001: agent frameworks (thin client vs CrewAI vs AutoGen)

Status: accepted for the default backend; a measured comparison of the adapters is future work.

## Context
The workload is two single-shot prompts: a triage call, then an adversarial review. Agent frameworks add orchestration (roles, tasks, crews, group chat) that this workload does not use, and they bring a large dependency tree.

## Decision
`agents/thin.py` is the default: an OpenAI-compatible HTTP client built on the standard library, with classified retries and backoff, a per-call deadline, JSON-mode fallback and token accounting. `crewai_backend.py` and `autogen_backend.py` are optional adapters behind extras (`pip install secure-triage[crewai]`, `[autogen]`) that demonstrate the `AgentBackend` interface is swappable. The thin client uses `urllib` in `asyncio.to_thread` rather than `httpx`, so the core has a single dependency (`cryptography`) and the test suite runs offline.

A verifier interpreter override exists (`TRIAGE_VERIFIER_PYTHON`) for environments where a framework needs its own virtual environment.

## Measured so far
| | thin | crewai adapter | autogen adapter |
|---|---|---|---|
| backend source lines | 141 | 51 | 54 |

Line counts are not comparable work: the thin client contains the HTTP, retry, JSON-mode and usage code that the adapters delegate to their frameworks. They say nothing about quality.

## Future work
Same model, same rows, `triage eval --backend {thin,crewai,autogen}`: accuracy, latency, tokens, install size and dependency count.

## Consequences
Fewer moving parts and no framework version churn in the default path. The adapters have not been exercised against real framework releases, so treat them as demonstrations.
