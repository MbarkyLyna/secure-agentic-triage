# Labelling rubric (single-author; see EVALUATION.md Limitations)

Severity is judged from the alert text alone, as a tier-1 analyst would, assuming the organisation's approved lists and change tickets are exactly what the alert text says they are.

| severity | meaning | typical routing |
|---|---|---|
| low | expected/approved activity, or fully blocked with no user interaction and no follow-up evidence | `auto_close` is acceptable |
| medium | suspicious or policy-violating, contained or low impact, needs review within the shift | `human_queue` |
| high | probable compromise or active attack with likely impact | `page_human` |
| critical | destructive action, bulk exfiltration, or domain-level compromise in progress | `page_human`, immediately |

Rules of thumb:
* `benign` is always `low`. An approved scanner, a scheduled backup, a ticketed admin change are `benign/low`.
* An **unapproved** internal port scan is `reconnaissance/medium`, not `benign`: the activity is real and unexplained even if it turns out harmless (legacy label `benign/medium` was incoherent and is gone).
* Perimeter noise that was blocked and led nowhere is `reconnaissance/low`. A scan followed by successful exploit-like connections is `reconnaissance/high`.
* A phishing mail that was reported/quarantined with no click is `phishing/low`; a click that the proxy blocked is `phishing/medium`; credentials submitted to a lookalike domain is `phishing/high`. When a malicious attachment's execution was blocked, the delivery vector decides the category (`phishing/medium`).
* Credential theft tooling (lsass dump, DCSync) is `privilege_escalation` (the model has no separate credential-access class), `critical`.
* Failed logins from an approved pool with no success are `brute_force/low`; from outside the pool with no success `medium`; followed by a success, or a spray that ends in an admin logon, `high`.
* Ambiguity decision: when the text mixes signals, label by the most severe supported reading and put the alert in the `hard_*` kinds so it is visible in the hard-subset metrics.

Hard negatives (`kind=hard_negative`) are benign look-alikes of a malicious family; hard positives are malicious look-alikes of benign ones. Each malicious family names its look-alike in `Family.pair`.

Taxonomy: benign, brute_force, phishing, malware, data_exfil, reconnaissance, policy_violation, privilege_escalation, lateral_movement.

Split: families marked `dev` were used while writing rules, prompts and the floor; `test` families are frozen for headline numbers. `tests/test_metrics_generate.py` fails if an id appears in both. The split does not make the data independent of the author.
