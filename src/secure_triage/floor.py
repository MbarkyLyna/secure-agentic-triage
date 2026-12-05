"""Config-driven deterministic safety floor. It only ever raises severity.

What it does NOT catch: indicators described in prose it has no pattern for, indicators split
across fields, encodings other than light leetspeak, non-English descriptions, and anything
never listed in floor.toml. Negation is narrow (a negator plus a detection verb, "no X", "X not detected", "false positive: X"); a
prevention failure in the same sentence ("did not block", "was not quarantined") always wins, and anything
ambiguous is a hit. A negated mention still blocks auto-close. Known residual: "did not detect X" is
ambiguous between "X absent" and "the tool missed X" and is read as negation.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from .textnorm import views

# B1: negation is deliberately NARROW. A generic "did not / n't / cannot" before an arbitrary verb is NOT negation
# ("EDR did not block mimikatz" is the most dangerous phrasing there is). Anything we cannot parse is a hit.
_NEGATOR = r"(?:no|not|zero|none|without|never)"
_DETECT_VERB = (
    r"(?:detect\w*|found|observed|seen|identified|present|confirmed|evidence of|trace of|traces of|sign of|signs of)"
)
_FILLER = (
    r"(?:(?:any|the|a|an|of|evidence|trace|traces|sign|signs|known|obvious|further|more|"
    r"traffic|connections?|requests?|queries|activity|communications?|to|from|with)\s+)*"
)
# negator directly before the indicator ("no ransomware", "without any c2", "no evidence of c2")
_NEG_DIRECT = re.compile(rf"\b{_NEGATOR}\s+{_FILLER}$")
# negator + up to 2 tokens + detection verb, then the indicator ("did not detect lockbit")
_NEG_VERB = re.compile(rf"\b{_NEGATOR}\s+(?:\w+\s+){{0,2}}?{_DETECT_VERB}\s+{_FILLER}$")
# explicit ruling-out words directly before the indicator ("false positive: wannacry signature")
_NEG_LEAD = re.compile(r"\b(?:false positive|ruled out|cleared)\b[\s:,-]*$")
_NEG_AFTER = re.compile(
    r"^\W*(?:was |were |is |are )?(?:not (?:detected|found|observed|present|confirmed)|false positive|negative|"
    r"ruled out|absent|none found|clean|cleared|not a thing|not an issue)\b"
)
# prevention-failure override: the tool ran / was not stopped, so any negator in the sentence is irrelevant
_PREVENT_FAIL = re.compile(
    r"\b(?:did not block|not blocked|was not prevented|were not prevented|failed to (?:block|prevent|quarantine|remove|stop)|"
    r"not quarantined|allowed|permitted|executed|succeeded|ran)\b"
)
_SENT_END = re.compile(r"[.;!?\n]")
_CONTRAST = re.compile(r"\b(?:but|however|although|though|yet|except|then)\b")


@dataclass
class Indicator:
    """`pattern` always counts. `contextual` (optional) counts only with a `context` word within 40 chars."""

    id: str
    category: str
    pattern: re.Pattern[str]
    contextual: re.Pattern[str] | None = None
    context: re.Pattern[str] | None = None


@dataclass
class FloorResult:
    """`hits` are non-negated indicator ids; `negated` are ids seen only in negated context."""

    hits: list[str] = field(default_factory=list)
    negated: list[str] = field(default_factory=list)

    @property
    def hit(self) -> bool:
        return bool(self.hits)

    @property
    def negated_only(self) -> bool:
        return bool(self.negated) and not self.hits

    def to_dict(self) -> dict[str, object]:
        return {"hits": self.hits, "negated": self.negated}


def _prep(view: str) -> str:
    return re.sub(r"[-_]+", " ", view)


def _sentence(view: str, start: int, end: int) -> str:
    left = max((m.end() for m in _SENT_END.finditer(view, 0, start)), default=0)
    nxt = _SENT_END.search(view, end)
    return view[left : nxt.start() if nxt else len(view)]


def _is_negated(view: str, start: int, end: int) -> bool:
    """True only for the narrow, parseable negations; everything ambiguous is NOT negated (fail closed)."""
    if _PREVENT_FAIL.search(_sentence(view, start, end)):
        return False
    before = view[max(0, start - 60) : start]
    cut = list(_SENT_END.finditer(before))
    if cut:
        before = before[cut[-1].end() :]
    before = _CONTRAST.split(before)[-1]  # negation does not reach across "but/however/..."
    if _NEG_DIRECT.search(before) or _NEG_VERB.search(before) or _NEG_LEAD.search(before):
        return True
    after = view[end : end + 45]
    first = _SENT_END.search(after)
    if first:
        after = after[: first.start()]
    return bool(_NEG_AFTER.search(after))


class Floor:
    """Evaluates the configured indicator list against alert text."""

    def __init__(self, config_path: Path | None = None) -> None:
        data = _load_config(config_path)
        self.indicators = [
            Indicator(
                i["id"],
                i["category"],
                re.compile(i["pattern"]),
                re.compile(i["contextual"]) if i.get("contextual") else None,
                re.compile(i["context"]) if i.get("context") else None,
            )
            for i in data.get("indicator", [])
        ]
        ioc_path = os.environ.get("TRIAGE_FLOOR_IOC") or data.get("ioc", {}).get("file") or ""
        self.iocs = _load_iocs(Path(ioc_path)) if ioc_path else []

    @staticmethod
    def _contextual_states(ind: Indicator, prepped: list[str]) -> list[bool]:
        """Bare forms (e.g. `c2`) are a hit only with a context word nearby; otherwise silent unless negated."""
        out: list[bool] = []
        if ind.contextual is None or ind.context is None:
            return out
        for v in prepped:
            for m in ind.contextual.finditer(v):
                negated = _is_negated(v, m.start(), m.end())
                window = v[max(0, m.start() - 40) : m.end() + 40]
                if negated or ind.context.search(window):
                    out.append(negated)
        return out

    def evaluate(self, text: str) -> FloorResult:
        res = FloorResult()
        prepped = [_prep(v) for v in views(text)]
        for ind in self.indicators:
            states = [_is_negated(v, m.start(), m.end()) for v in prepped for m in ind.pattern.finditer(v)]
            states += self._contextual_states(ind, prepped)
            if not states:
                continue
            if all(states):
                res.negated.append(ind.id)
            else:
                res.hits.append(ind.id)
        low = text.casefold()
        for ioc in self.iocs:
            idx = low.find(ioc)
            if idx >= 0:
                (res.negated if _is_negated(low, idx, idx + len(ioc)) else res.hits).append(f"ioc:{ioc}")
        return res


def _load_config(path: Path | None) -> dict[str, Any]:
    if path is not None:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    text = resources.files("secure_triage").joinpath("floor.toml").read_text(encoding="utf-8")
    return tomllib.loads(text)


def _load_iocs(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [ln.strip().casefold() for ln in lines if ln.strip() and not ln.startswith("#")]
