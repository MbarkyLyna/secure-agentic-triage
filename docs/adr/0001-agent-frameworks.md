# ADR 0001: agent frameworks (thin client vs CrewAI vs AutoGen)

Status: accepted for the default; **comparison PENDING LIVE RUN**.

## Context
The workload is two single-shot prompts (triage, then an adversarial review). The original repo used CrewAI for the first and AutoGen AgentChat for the second, and shipped a 994 MB Windows virtualenv for the AutoGen side because the two were assumed not to install together.

## T0.5: was the two-venv claim true?
**Not reproduced; not disproved.** The authoring environment had no network, so `uv lock`/`pip install` of CrewAI + AutoGen AgentChat + autogen-ext[openai] could not be attempted and no resolver output exists. To settle it, run on a networked machine:
```bash
uv lock                                   # with extras crewai and autogen both declared in pyproject.toml
uv sync --extra crewai --extra autogen
```
Record the resolver error or success here. Design consequence in either case: the default install needs neither framework, and a verifier interpreter override exists (`TRIAGE_VERIFIER_PYTHON`, `sandbox.process.venv_python` chooses `Scripts/python.exe` vs `bin/python` by `os.name`, tested). If a conflict is confirmed, add `workers/autogen/pyproject.toml` with its own lock and point `TRIAGE_VERIFIER_PYTHON` at that venv; if not, nothing more is needed.

## Decision
`agents/thin.py` (OpenAI-compatible HTTP via the standard library, retry/backoff, JSON-mode fallback, token usage) is the default. `crewai_backend.py` and `autogen_backend.py` are optional adapters behind extras that prove the `AgentBackend` interface is swappable. Deviation from the task text: the thin client uses `urllib` in `asyncio.to_thread` rather than `httpx`, so the core has a single dependency (`cryptography`) and the whole suite runs offline.

## Measured so far
| | thin | crewai adapter | autogen adapter |
|---|---|---|---|
| backend source lines | 141 | 51 | 54 |

Line counts are not comparable work: the thin client contains the HTTP, retry, JSON-mode and usage code that the adapters delegate to their frameworks. They say nothing about quality.

## PENDING (needs network + key; commands in TODO_HUMAN.md)
Same model, same rows, `triage eval --backend {thin,crewai,autogen}`: accuracy, latency, tokens, install size, dependency count. Until then the README makes no claim beyond: the frameworks add orchestration (roles, tasks, crews, group chat) that this two-prompt workload does not use.

## Consequences
Fewer moving parts and no framework version churn in the default path; the adapters are untested against real framework releases (no network), so treat them as demonstrations.
