# TODO for a human

Everything here was blocked in the authoring environment (no network, no API key, no Docker, no Windows, no uv/ruff/mypy/pytest installed). The 177 tests were run with a small local stand-in for pytest, not real pytest.

1. **Lock dependencies (blocking CI).** `uv lock && git add uv.lock && git commit -m "chore: add uv.lock"`. CI uses `uv sync --frozen`, which fails without it. Check the upper bounds for `crewai` and `autogen-*` in `pyproject.toml` against current releases (could not verify).
2. **Run the real toolchain and fix what it finds.** `uv sync && uv run ruff check . && uv run ruff format . && uv run mypy --strict src && uv run pytest -q --cov=secure_triage --cov-fail-under=85`. Not run here: expect some ruff/mypy findings and an unmeasured coverage figure (a stdlib trace estimate was unreliable for subprocess and async code, so no coverage number is claimed).
3. **Windows and macOS.** Push and read CI on `windows-latest`. Untested: file-mode checks are skipped on NTFS, `prctl` hardening does not exist there, subprocess and path handling was written cross-platform but never run.
4. **Docker.** `docker build -f docker/Dockerfile -t secure-triage-worker:latest .` then `uv run pytest -m docker tests/test_isolation_redteam.py -q`. Then run `triage run --sandbox container ...` once. Allowlisted egress is NOT implemented; add a proxy sidecar or network policy if you need it.
5. **Valid live run.** `export LLM_API_KEY=...; uv run triage models` (pick a JSON-capable free model), then `TRIAGE_DEBUG=1 uv run triage eval --n 20 --model <id>` until agent failures are 0, then `uv run triage eval --n 600 --repeats 3 --model <id> --verifier-model <other-family-id>`; repeat with a second model. Fill the results block: `python -m eval.report results/<file>.json --update EVALUATION.md`; then update README and `INTERVIEW_PREP.md` numbers from the same file. If prices apply add `--price-in/--price-out`.
6. **Measure manual triage time.** Time yourself on 20 alerts with a stopwatch, take the median, pass `--manual-min <median>`; never guess it.
7. **Framework comparison + two-venv question (ADR 0001).** On a networked machine: `uv lock` with both extras, record resolver output; then `triage eval --backend thin|crewai|autogen --n 120 --model <same id>` and record accuracy, latency, tokens, `du -sh .venv`, dependency counts.
8. **Real datasets.** Download Splunk attack_data, CICIDS2017 flows, EVTX-ATTACK-SAMPLES (exported to JSONL); `python -m eval.adapters.<name> <in> out.jsonl`; `triage eval --data out.jsonl --model <id>`. The label mappings in the adapters are the author's: review them.
9. **Review the labels** (`eval/labels.md`, family severities) with a second person and compute agreement.
10. **Git history.** The first commit tracked `triage.db` and `results.json`. If they contained anything sensitive, purge history (e.g. `git filter-repo --path triage.db --path results.json --invert-paths`) and force-push yourself; this was not done.
11. **Presidio.** `pip install '.[ner]'`, run `triage eval ... ` with NER enabled (hook exists in `Anonymizer(ner=True)`, not wired to a CLI flag) and measure recall on `eval/fixtures/pii_labelled.jsonl`.
12. **Verify the README quickstart verbatim on a clean machine** (not done).
13. **Publish** to GitHub; enable branch protection; add the `LLM_API_KEY` secret for `live-eval.yml`.

## Deviations from AGENT_INSTRUCTIONS.md (all intentional, listed for review)
* Thin client uses `urllib`, not `httpx`; model JSON is validated with hand-written strict validators, not pydantic/jsonschema (offline, single dependency).
* Test-first was done as a reproduction of the legacy bugs against the original code (`docs/legacy/repro.py`, output committed) rather than one commit per failing test; new tests then assert the fixed behaviour.
* The golden regression test of the old mock `eval --n 80` was not done: the generator, taxonomy and labels changed on purpose, so a byte-for-byte golden would have been meaningless.
* Commits are per phase, not per task.
* Extra modules `prompts.py`, `parsing.py`, `textnorm.py`, `floor.toml`; `verify()` takes the injection report as a third argument.
* Not implemented: HMAC/encryption of `id`/`ts` columns (listed in THREAT_MODEL), optional LLM paraphrase cache, git-notes anchoring, allowlisted egress, `--follow` is a polling tail (no inotify).
