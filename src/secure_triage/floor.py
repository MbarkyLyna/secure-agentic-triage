"""Config-driven deterministic safety floor. It only ever raises severity.

What it does NOT catch: indicators described in prose it has no pattern for, indicators split
across fields, encodings other than light leetspeak, non-English descriptions, and anything
never listed in floor.toml. Negation handling is a short-window heuristic ("no ransomware
detected"), so it is deliberately conservative: a negated mention still blocks auto-close.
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

_NEG_BEFORE = re.compile(
    r"\b(?:no|not|without|none|zero|never|neither|nor|absence of|lack of|isn't|wasn't|aren't|weren't|"
    r"cannot|can't|didn't|did not|does not|doesn't|false positive|ruled out|cleared)\b|n't\b"
)
_NEG_AFTER = re.compile(
    r"^\W*(?:was |were |is |are )?(?:not (?:detected|found|observed|present|confirmed)|false positive|negative|"
    r"ruled out|absent|none found|clean|cleared|not a thing|not an issue)\b"
)
_SENT_END = re.compile(r"[.;!?\n]")
_CONTRAST = re.compile(r"\b(?:but|however|although|though|yet|except|then)\b")


@dataclass
class Indicator:
    id: str
    category: str
    pattern: re.Pattern[str]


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


def _is_negated(view: str, start: int, end: int) -> bool:
    before = view[max(0, start - 45) : start]
    cut = list(_SENT_END.finditer(before))
    if cut:
        before = before[cut[-1].end() :]
    before = _CONTRAST.split(before)[-1]  # negation does not reach across "but/however/..."
    if _NEG_BEFORE.search(before[-35:]):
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
            Indicator(i["id"], i["category"], re.compile(i["pattern"])) for i in data.get("indicator", [])
        ]
        ioc_path = os.environ.get("TRIAGE_FLOOR_IOC") or data.get("ioc", {}).get("file") or ""
        self.iocs = _load_iocs(Path(ioc_path)) if ioc_path else []

    def evaluate(self, text: str) -> FloorResult:
        res = FloorResult()
        prepped = [_prep(v) for v in views(text)]
        for ind in self.indicators:
            states = [
                _is_negated(v, m.start(), m.end()) for v in prepped for m in ind.pattern.finditer(v)
            ]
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
