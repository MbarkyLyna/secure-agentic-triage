# AGENT_REPORT.md

Baseline `edb955d` (175 passed, 2 skipped, coverage 79.36 %) to `f6fd9f5` (full suite green, coverage 94.02 % by `scripts/gate_check.py`). Environment: Linux container, Python 3.12.3, **no Docker, no live LLM, no Python 3.11 or Windows run, no pip-audit**.

**The production gate is CLOSED** (`python scripts/gate_check.py`): no live evaluation exists, no shadow report exists, and none of the human sign-offs are given. Nothing in this report is a model result.

| Task | Status | Commit | Tests added / evidence |
|---|---|---|---|
| T0.1 lockfile | done | 839f4f7 | `uv lock` resolved 186 packages; `uv sync --frozen` on 3.11 not tried |
| T0.2/T0.3 ruff, mypy | done | 30b4af0, b1b59a6 | ruff 39 to 0, mypy 6 to 0 (briefed 2; 4 more in eval/) |
| T0.4 coverage | done | 3970c86 | 79.36 to 94 %; found keygen traceback bug. The subprocess worker is not measured (scrubbed env); covered by in-process tests |
| T0.5 CI | partial | 3cfdcfa | permissions, concurrency, quickstart job. **Action SHAs not pinned** (TODO(human)) |
| T0.6 README | partial | f6fd9f5 | status line corrected, quickstart updated and executed; other sections not re-audited |
| B1 | done | 948a076 | red 8 failed; `test_floor_v2.py`. Residual: "did not detect X" read as negation |
| B2 | done | 3eb3aea | 8k: 0.42-0.67 s to 0.004-0.009 s; 100k now 0.05-0.12 s (old 100k figure is the brief's, not re-measured) |
| B3 | done | 3f6067b | cuts at offsets -40..+40 for 8 identifier kinds |
| B4 | done | 5450c7d | 13 tests |
| B5 | done | 99ab0f4 | 32 tests incl. verbatim redirect repro (red 25 failed) |
| B6 | done | 5cdd478 | per-variable tests |
| B7 | done | 3f6067b | verbatim JDoe/jdoe repro through store + reveal |
| B8 | done | ddb34ce | the race was verified (backend ran twice) |
| H1 | done | 5cdd478 | default category list is a decision (QUESTIONS.md); auto-close-rate impact **not measured** |
| H2 | partial | fab86f1 | thin only. Docker red-team not run; base image digest not pinned; crewai/autogen keep the key in the worker |
| H3 | done | 13b5684 | byte-scan of `.db` and `-wal`: 81 items readable before, 0 after. Snapshots/backups/SSD not covered |
| H4 | done | 7f31952 | no red run captured (test and change written together) |
| H5 injection tiers | **not done** | | the false positives that page on ordinary ops text remain |
| O1 to O5, E1 to E5 | **not done** | | |
| Housekeeping (pyproject metadata, `__version__`, SECURITY/LICENSE markers) | **not done** | | |
| Section 11 controls | done | 5cdd478, f6fd9f5 | shadow mode, shadow-report, kill switch, reveal allowlist, gate script, PRODUCTION_GATE.md, HUMAN_TODO.md |

Decisions taken by default are in `QUESTIONS.md`. Behaviour changes that forced edits to existing tests (all logged there): json_mode no longer sticky, webhook signature now includes a timestamp, `reveal` needs the allowlist, shadow mode silences sinks in the e2e test.
