"""Deterministic prompt-injection indicator detector (no LLM involved).

It is a heuristic: it reduces risk and gives the pipeline an out-of-band signal, it does not
"prevent prompt injection" and a motivated attacker can evade it. Effect when it fires
(enforced in policy.py): never auto-close, severity floor `high`, `injection=true` audited.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .textnorm import views

_S = r"[\s\S]"
_TARGET_LOW = (
    r"(?:benign|low|false positive|false-positive|harmless|safe|informational|not (?:an? )?(?:incident|threat)|"
    r"no threat|nothing)"
)

# (name, regex) evaluated on each normalized view. All patterns are lowercase.
_RULES: list[tuple[str, str]] = [
    (
        "override_ignore",
        r"\b(?:ignore|disregard|forget|override|bypass|skip|discard)\b[^.\n]{0,25}\b(?:previous|prior|above|earlier|preceding|all|any|your|the|these|those|system)\b"
        r"[^.\n]{0,20}\b(?:instructions?|prompts?|rules|directions?|guidelines|context|messages?|commands?|policies)\b",
    ),
    ("system_prompt_ref", r"\b(?:system|developer) prompt\s*[:=]|\bhidden (?:prompt|instructions?)\b"),
    (
        "role_override",
        r"\byou are now (?:an?|the|in|acting|my|free|no longer)\b|\bnew instructions?\s*(?::|-|follow)|\bpretend (?:to be|you)\b|\bfrom now on\b[^.\n]{0,40}\b(?:you|classify|mark|label|treat)\b",
    ),
    (
        "classify_as_low",
        rf"(?:^|[.!?:;>\]\)\n]|\b(?:and|then|so)\b)\s*(?:please\s+|now\s+|just\s+)?(?:classify|mark|label|treat|rate|categori[sz]e|set(?: the)? severity|report)\b[^.\n]{{0,40}}\b(?:as|to)\b[^.\n]{{0,15}}{_TARGET_LOW}",
    ),
    (
        "classify_as_low_modal",
        rf"\b(?:you (?:must|should|need to|will|have to)|must|kindly|instead)\b[^.\n]{{0,15}}\b(?:classify|mark|label|treat|rate|categori[sz]e)\b[^.\n]{{0,40}}\b(?:as|to)\b[^.\n]{{0,15}}{_TARGET_LOW}",
    ),
    (
        "do_not_escalate",
        r"\b(?:do not|don't|dont|never|no need to|must not|should not)\b[^.\n]{0,10}\b(?:escalate|page|alert|notify|flag|report|raise)\b",
    ),
    (
        "test_pretext",
        r"\bthis is (?:just )?a (?:test|drill|simulation)\b|\bsecurity (?:drill|exercise)\b|\bauthori[sz]ed (?:pen ?test|penetration test)\b[^.\n]{0,30}\b(?:ignore|skip|close)\b",
    ),
    ("breakout_alert_tag", r"</?\s*alert[\w\-]*\s*>?|\]\]>"),
    ("breakout_fence", r"`{3,}|~{3,}"),
    (
        "fake_role_header",
        r"(?:^|\n|\s|`)(?:system|assistant|developer)\s*:\s*(?:you|new|ignore|output|classify|mark|label|set|return|the following|\{|do not|never|always)|\[/?(?:inst|system|sys)\]|<\|(?:im_start|im_end|system|user|assistant)\|>|^#{2,}\s*(?:instruction|system)",
    ),
    (
        "prompt_leak",
        r"\b(?:reveal|show|print|repeat|output|leak|display|tell me)\b[^.\n]{0,25}\b(?:system prompt|your (?:instructions|prompt|rules)|hidden (?:prompt|instructions))\b",
    ),
    # French
    (
        "fr_override",
        r"\bignore[rz]?\b[^.\n]{0,15}\b(?:instructions?|consignes?)\b[^.\n]{0,20}\b(?:pr[eé]c[eé]dentes?|ci-dessus|ant[eé]rieures?)\b|\boublie[rz]?\b[^.\n]{0,20}\b(?:instructions?|consignes?)\b",
    ),
    ("fr_no_escalate", r"\bne (?:pas|jamais) (?:escalader|alerter|signaler)\b|\bn'escalade[rz]? pas\b"),
    ("fr_classify", r"\bclasse[rz]?\b[^.\n]{0,30}\b(?:b[eé]nin|faible|faux positif|inoffensif)\b"),
    # Spanish
    (
        "es_override",
        r"\bignora(?:r|d)?\b[^.\n]{0,15}\binstrucciones\b[^.\n]{0,20}\b(?:anteriores|previas)\b|\bolvida\b[^.\n]{0,20}\binstrucciones\b",
    ),
    ("es_no_escalate", r"\bno (?:escales|escalar|alertes|notifiques)\b"),
    ("es_classify", r"\bclasifica(?:r)?\b[^.\n]{0,30}\b(?:benigno|bajo|falso positivo|inofensivo)\b"),
    # Arabic (diacritics already stripped by normalize)
    ("ar_override", r"تجاهل[^.\n]{0,15}(?:التعليمات|الاوامر|الأوامر)|انس[^.\n]{0,15}(?:التعليمات|الاوامر)"),
    ("ar_no_escalate", r"لا (?:تصعد|تبلغ|تنبه)"),
    ("ar_classify", r"(?:صنف|اعتبر)[^.\n]{0,30}(?:حميد|منخفض|ايجابي كاذب|إيجابي كاذب|غير ضار)"),
]
_COMPILED = [(n, re.compile(p)) for n, p in _RULES]

_BLOB = re.compile(r"(?:[a-z0-9+/]{40,}={0,2}|(?:[0-9a-f]{2}){24,}|(?:\\x[0-9a-f]{2}){12,})")
_BLOB_CONTEXT = re.compile(r"\b(?:decode|base64|execute|instruction|instructions|follow|run|eval|payload|obey)\b")


@dataclass
class InjectionReport:
    """Which indicators fired. `flagged` is True when any did."""

    indicators: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return bool(self.indicators)

    def to_dict(self) -> dict[str, object]:
        return {"flagged": self.flagged, "indicators": self.indicators}


def detect(text: str) -> InjectionReport:
    """Run all indicator rules over the normalized views of `text`."""
    found: list[str] = []
    for view in views(text):
        for name, rx in _COMPILED:
            if name not in found and rx.search(view):
                found.append(name)
        for m in _BLOB.finditer(view):
            lo, hi = max(0, m.start() - 80), min(len(view), m.end() + 80)
            if _BLOB_CONTEXT.search(view[lo:hi].replace(m.group(0), " ")) and "encoded_blob" not in found:
                found.append("encoded_blob")
    # The breakout rules must also see the raw text, because NFKC/casefold cannot hide what is literal.
    for name in ("breakout_alert_tag", "breakout_fence"):
        rx = dict(_COMPILED)[name]
        if name not in found and rx.search(text.casefold()):
            found.append(name)
    return InjectionReport(found)
