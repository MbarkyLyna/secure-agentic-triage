"""Text normalization shared by the injection detector and the safety floor."""

from __future__ import annotations

import re
import unicodedata

_INVISIBLE = re.compile("[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u061c]")
_ARABIC_MARKS = re.compile("[\u064b-\u065f\u0670\u0640]")
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "һ": "h",
        "ո": "n",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "α": "a",
        "ε": "e",
    }
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_WS = re.compile(r"\s+")


def normalize(text: str) -> str:
    """NFKC, strip invisible/bidi controls and Arabic marks, homoglyph-fold, casefold, collapse space."""
    t = unicodedata.normalize("NFKC", text)
    t = _INVISIBLE.sub("", t)
    t = _ARABIC_MARKS.sub("", t)
    t = t.translate(_HOMOGLYPHS).casefold()
    return _WS.sub(" ", t).strip()


def leet_view(normalized: str) -> str:
    """Second view with light leetspeak undone (only applied alongside the plain view)."""
    return normalized.translate(_LEET)


def views(text: str) -> list[str]:
    """Distinct normalized views to match against: plain, then de-leeted when different."""
    plain = normalize(text)
    leet = leet_view(plain)
    return [plain] if leet == plain else [plain, leet]
