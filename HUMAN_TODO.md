# HUMAN_TODO.md: things only a human can do (the agent will not fake any of them)

`scripts/gate_check.py` reads the sign-off lines below. A line counts only when the box is checked (`[x]`), it has the exact
`SIGNOFF <ID>:` form, and the text after the colon names a person and a date and contains no `TODO`. Edit the line yourself.

## Gate sign-offs (production gate, `docs/PRODUCTION_GATE.md`)

Do not run this on any employer or school alert data without written permission from whoever owns that data.

- [ ] SIGNOFF DATA_OWNER_PERMISSION: TODO(human) name, date. Written permission from the owner of the alert data.
- [ ] SIGNOFF DPIA_LAWFUL_BASIS_DPA: TODO(human) name, date. DPIA, lawful basis, data-processing agreement with the LLM provider, transfer assessment (see THREAT_MODEL.md).
- [ ] SIGNOFF RETENTION_POLICY: TODO(human) name, date. Retention for sinks, anchors and backups (a backup made before `purge` defeats shredding).
- [ ] SIGNOFF REVEAL_GOVERNANCE: TODO(human) name, date. Who may run `reveal` (the `TRIAGE_REVEAL_ALLOWLIST` file), who reviews `reveal` audit events, where external anchors are stored.
- [ ] SIGNOFF INCIDENT_PROCEDURE: TODO(human) name, date. What happens when a critical alert was missed.
- [ ] SIGNOFF LOCAL_ONLY_OR_HOSTED_PROVIDER: TODO(human) name, date. Either `LLM_LOCAL_ONLY=1` with a local model, or an explicit decision to use a named hosted provider.
- [ ] SIGNOFF SHADOW_COMPARISON_REVIEWED: TODO(human) name, date. You reviewed `results/shadow-report.json` (model decision vs analyst decision).
- [ ] SIGNOFF CI_GREEN_MAIN: TODO(human) name, date. CI is green on the main branch (the agent cannot see your CI).

## Work items

1. **Live evaluation on two real models, with repeats** (needs `LLM_API_KEY`): `triage eval --backend thin --model ... --repeats 3`, then `python -m eval.report`. Do this for two different models. This is the single most valuable missing artifact: today there are zero measured model results. The README table is filled only by `eval.report`.
2. **Shadow run on real alerts**: `triage run` (shadow is the default) over a period of real traffic, analysts record their own decision per alert as JSONL `{"id", "decision"}`, then `triage shadow-report --analyst-file ... --out results/shadow-report.json`. The gate wants >= 200 compared alerts and zero cases where the model would have closed what an analyst escalated.
3. **Enabling auto-close** is a separate, deliberate act: `--no-shadow` plus `TRIAGE_ENABLE_AUTOCLOSE=1`. Keep `TRIAGE_DISABLE_AUTOCLOSE=1` ready as the kill switch.
4. Create the `reveal` allowlist: a file owned by the operator, mode 0600, one OS username per line; point `TRIAGE_REVEAL_ALLOWLIST` at it.
5. **Pin GitHub Actions to commit SHAs** in `.github/workflows/*.yml` (marked `TODO(human)`; the agent made no network calls to resolve them and will not invent hashes).
6. **Pin the Docker base image by digest** in `docker/Dockerfile` (marked `TODO(human)`), then build it and run the container red-team and one `--sandbox container` run (Docker was not available to the agent).
7. Time yourself triaging 20 alerts manually for `--manual-min`.
8. Second labeller on `eval/labels.md` and inter-annotator agreement.
9. Review the adapter label mappings against each dataset's documentation.
10. Decide what to do with `INTERVIEW_PREP.md` and `TODO_HUMAN.md` in a public repo root; git history contains an early `triage.db` and `results.json` (encrypted synthetic data, no key file committed). Rewrite history only if you decide it matters.
11. Real name and contact in `LICENSE` and `SECURITY.md` (`TODO(human)`).
12. Do not use the `crewai` / `autogen` backends with real data: they still hold the API key inside the worker (H2 covers `thin` only).
13. Run `pip-audit` and test on Python 3.11 and on Windows (not done in the agent's environment).
