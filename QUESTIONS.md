# QUESTIONS.md: decisions taken by default (R9)

Format: question, default taken, how to reverse.

## B1: floor negation
- **Q:** "did not detect X" is ambiguous (X absent vs. the tool missed X). **Default:** negation, as the brief's must-negate list requires.
  **Reverse:** remove `_DETECT_VERB` handling in `floor.py::_NEG_VERB`; "did not detect lockbit" then becomes a hit.
- **Q:** the pre-existing test `test_floor_custom_config_and_ioc` asserted "no traffic to evil-domain.example" is negated, which
  used to rely on the broad negation. **Default:** kept the test unchanged and added existence nouns (`traffic|connection|request|query|activity|communication`
  plus `to|from|with`) to the narrow negator filler so it still passes. **Reverse:** drop those words from `_FILLER`; the test would then
  need to expect a hit (fail closed).
- **Q:** bare `c2` needs a context word within 40 chars. Negated bare mentions ("C2 not observed") are still reported as negated. **Default:** yes.
