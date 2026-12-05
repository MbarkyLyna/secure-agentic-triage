"""Regex pseudonymization of structured identifiers (runs in the main process only).

Limits (see THREAT_MODEL.md): free-text person names, addresses and identifiers that do not
match a pattern are NOT covered. An optional Presidio NER stage can be enabled
(`pip install secure-triage[ner]`), off by default.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import ipaddress
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass

_STOP_AFTER_USER = (
    "from|on|at|in|is|was|has|had|did|failed|clicked|uploaded|logged|logon|login|with|to|for|and|or|the|"
    "a|an|by|not|no|name|id|locked|lockout|disabled|enabled|created|deleted|added|removed|changed|"
    "account|accounts|session|sessions|agent|activity|that|this|who|which|attempted|tried|successfully|"
    "reported|opened|submitted|downloaded|ran|executed|launched|installed|accessed|performed|requested|"
    "de|du|des|depuis|sur|pour|en|et|ou|le|la|les|del|desde|para|y|el|compte|cuenta|authenticated|signed|connected|started|stopped|modified|belongs|exists|unknown|dormant|admin"
)


# username-looking token: starts with a letter, contains . or _ , and is not a file/domain name
_NAME_SHAPE = r"(?!\w+(?:\.\w+)*\.(?:exe|dll|docm?|scr|bak|locked|txt|log|local|com|org|net|tn|example|corp)\b)[a-z][a-z0-9]*(?:[._][a-z0-9]+)+"


@dataclass(frozen=True)
class Rule:
    """One redaction rule: `group` selects the sensitive span of the match."""

    kind: str
    pattern: re.Pattern[str]
    group: int = 0
    validate: Callable[[str], bool] | None = None


def _valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _valid_ipv6(text: str) -> bool:
    if not re.search(r"[0-9a-f]", text, re.I):
        return False
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


def _c(pattern: str, flags: int = re.I) -> re.Pattern[str]:
    return re.compile(pattern, flags)


# Order == priority (earlier rules win overlaps).
RULES: list[Rule] = [
    Rule("CRED", _c(r"(?<![\w.+-])[a-z][a-z0-9+.-]{0,29}://([^\s/@]{1,512})@"), group=1),
    Rule("EMAIL", _c(r"(?<![\w.+-])[\w.+-]{1,128}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,10}")),
    Rule("USER", _c(r"[\\/]users[\\/]([^\\/\s\"']+)"), group=1),
    Rule("USER", _c(r"/home/([^/\s\"']+)"), group=1),
    Rule("USER", _c(r"(?-i:\b[A-Z][A-Z0-9-]{1,14})\\([\w.$-]+)"), group=0),
    Rule(
        "USER",
        _c(
            r"""\b(?:[sd]?user(?:name)?|account(?:name)?|acct|login|uid|samaccountname|"""
            r"""subject(?:user)?name|target(?:user)?name|suid|duid)\s*[=:]\s*["']?([^\s,;"'<>)\]]+)"""
        ),
        group=1,
    ),
    Rule("USER", _c(r"""name=["'](?:Subject|Target)?UserName["']\s*>\s*([^<\s]+)"""), group=1),
    Rule(
        "USER",
        _c(
            rf"\b(?:user|utilisateur|usuario|account|acct|login)\s+(?!(?:{_STOP_AFTER_USER})\b)([\w.$-]+(?:\\[\w.$-]+)?)(?![\w.$\\-]|\s*[=:])"
        ),
        group=1,
    ),
    Rule("USER", _c(rf"\b(?:by|par|admin|administrator|technician|added|contractor|owner)\s+({_NAME_SHAPE})"), group=1),
    Rule("USER", _c(r"\b((?:svc|adm|sa)[._-][a-z0-9][\w.-]*)", re.I)),
    Rule("IBAN", _c(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", 0)),
    Rule("PHONE", _c(r"(?<!\w)\+\d{1,3}(?:[\s().-]?\d){7,12}\b")),
    Rule("IPV6", _c(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])"), validate=_valid_ipv6),
    Rule("MAC", _c(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")),
    Rule("IP", _c(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), validate=_valid_ipv4),
    Rule(
        "HOST",
        _c(
            r"\b(?:host(?:name)?|computer(?:name)?|workstation|machine|device|(?:src|dst)_?host|shost|dhost)"
            r"\s*[=:]\s*[\"']?([\w][\w.-]*)"
        ),
        group=1,
    ),
    Rule(
        "HOST", _c(r"\b(?:srv|server|wks|ws|db|dc|app|web|sql|fs|mail|vpn|fw|lt|pc|laptop|desktop|vm|node)[-_][\w-]+\b")
    ),
    # B2: anchored start + bounded labels; the unanchored form rescanned the dotted chain from every start (quadratic)
    Rule("HOST", _c(r"(?<![\w.-])[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,10}\.(?:corp|local|lan|internal|intra|ad)\b")),
]


def normalize_surface(text: str) -> str:
    """Case-fold for token derivation so case variants share one pseudonym."""
    return text.casefold()


class Anonymizer:
    """Replaces identifiers with HMAC tokens; keeps token -> surface forms for the vault.

    Tokens are `<KIND_hex>` with `token_len` hex chars (default 16 = 64 bits). If two
    different normalized values ever map to the same token within this instance, the
    later one gets a longer token, so no vault entry can be overwritten.
    """

    def __init__(self, pseudonym_key: bytes, token_len: int = 16, ner: bool = False) -> None:
        self._key = pseudonym_key
        self._len = token_len
        self._owner: dict[str, tuple[str, str]] = {}
        self._lock = threading.Lock()  # assess() runs the anonymizer in worker threads (B2.3)
        self._ner = _load_ner() if ner else None

    def _token(self, kind: str, value: str) -> str:
        with self._lock:
            return self._token_locked(kind, value)

    def _token_locked(self, kind: str, value: str) -> str:
        norm = normalize_surface(value)
        digest = hmac.new(self._key, f"{kind}|{norm}".encode(), hashlib.sha256).hexdigest()
        length = self._len
        while True:
            tok = f"<{kind}_{digest[:length]}>"
            owner = self._owner.get(tok)
            if owner is None:
                self._owner[tok] = (kind, norm)
                return tok
            if owner == (kind, norm):
                return tok
            if length >= len(digest):
                raise RuntimeError("token space exhausted")  # pragma: no cover
            length = min(len(digest), length + 2)

    def spans(self, text: str) -> list[tuple[int, int, str]]:
        """Non-overlapping (start, end, kind) spans, chosen by rule priority."""
        chosen: list[tuple[int, int, str]] = []
        candidates: list[tuple[int, int, int, str]] = []
        for prio, rule in enumerate(RULES):
            for m in rule.pattern.finditer(text):
                s, e = m.span(rule.group)
                if s < 0 or s == e:
                    continue
                if rule.validate is not None and not rule.validate(text[s:e]):
                    continue
                candidates.append((prio, s, e, rule.kind))
        if self._ner is not None:
            for s, e, kind in self._ner(text):
                candidates.append((len(RULES), s, e, kind))
        # B2: chosen spans are disjoint, so only the neighbours at the insertion point can overlap (O(n log n)).
        starts: list[int] = []
        ends: list[int] = []
        kinds: list[str] = []
        for _prio, s, e, kind in sorted(candidates):
            i = bisect.bisect_right(starts, s)
            if (i > 0 and ends[i - 1] > s) or (i < len(starts) and starts[i] < e):
                continue
            starts.insert(i, s)
            ends.insert(i, e)
            kinds.insert(i, kind)
        chosen = list(zip(starts, ends, kinds, strict=True))
        return chosen

    def anonymize(self, text: str) -> tuple[str, dict[str, list[str]]]:
        """Return (anonymized text, vault: token -> the original of EVERY occurrence, in order of appearance).

        B7: tokens are case-folded (so correlation works), but the vault keeps each occurrence's own surface form so
        `deanonymize` restores the text exactly.
        """
        out: list[str] = []
        vault: dict[str, list[str]] = {}
        pos = 0
        for s, e, kind in self.spans(text):
            tok = self._token(kind, text[s:e])
            vault.setdefault(tok, []).append(text[s:e])
            out.append(text[pos:s])
            out.append(tok)
            pos = e
        out.append(text[pos:])
        return "".join(out), vault


TOKEN_RE = re.compile(r"<[A-Z0-9]+_[0-9a-f]+>")


def deanonymize(text: str, vault: dict[str, list[str]]) -> str:
    """Restore the text exactly: the n-th occurrence of a token gets the n-th recorded original (vault v2, B7)."""
    seen: dict[str, int] = {}

    def back(m: re.Match[str]) -> str:
        tok = m.group(0)
        forms = vault.get(tok)
        if not forms:
            return tok
        n = seen.get(tok, 0)
        seen[tok] = n + 1
        return forms[n] if n < len(forms) else forms[-1]

    return TOKEN_RE.sub(back, text)


def deanonymize_v1(text: str, vault: dict[str, list[str]]) -> str:
    """Legacy vaults (distinct surface forms only): every token gets its first recorded form. Kept for old records."""
    return TOKEN_RE.sub(lambda m: vault[m.group(0)][0] if vault.get(m.group(0)) else m.group(0), text)


def truncate_anonymized(anon: str, vault: dict[str, list[str]], cap: int) -> tuple[str, dict[str, list[str]], bool]:
    """B3: cut AFTER pseudonymization, at the last whitespace at or before `cap`, never inside a `<KIND_hex>` token.

    Returns (kept text, vault restricted to the occurrences that survive, truncated?).
    """
    if len(anon) <= cap:
        return anon, vault, False
    cut = max(anon.rfind(" ", 0, cap + 1), anon.rfind("\n", 0, cap + 1), anon.rfind("\t", 0, cap + 1))
    if cut <= 0:  # no whitespace in the window: cut at the cap but back off to the start of a token we would split
        cut = cap
        for m in TOKEN_RE.finditer(anon, max(0, cap - 64), cap + 64):
            if m.start() < cut < m.end():
                cut = m.start()
                break
    kept = anon[:cut].rstrip()
    new_vault: dict[str, list[str]] = {}
    for tok, forms in vault.items():
        n = kept.count(tok)
        if n:
            new_vault[tok] = forms[:n]
    return kept, new_vault, True


def _load_ner() -> Callable[[str], list[tuple[int, int, str]]]:
    """Optional Presidio PERSON/LOCATION detector. Raises if not installed."""
    try:
        from presidio_analyzer import AnalyzerEngine  # type: ignore[import-not-found,unused-ignore]
    except ImportError as exc:
        raise RuntimeError("NER stage requested: pip install 'secure-triage[ner]'") from exc
    engine = AnalyzerEngine()  # pragma: no cover

    def run(text: str) -> list[tuple[int, int, str]]:  # pragma: no cover
        hits = engine.analyze(text=text, language="en", entities=["PERSON", "LOCATION"])
        return [(h.start, h.end, "PERSON" if h.entity_type == "PERSON" else "LOC") for h in hits]

    return run  # pragma: no cover
