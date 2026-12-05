"""Robust extraction and validation of model JSON output (no greedy regex)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from typing import Any

from .models import CATEGORIES, FailureReason, Severity, TriageResult, VerifyResult


class ParseFailure(Exception):
    """Structured parse failure carrying a FailureReason."""

    def __init__(self, reason: FailureReason, detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail}")
        self.reason = reason
        self.detail = detail


_THINK = re.compile(r"<think>.*?</think>", re.S | re.I)
_FENCE = re.compile(r"```[a-zA-Z0-9_-]*")


def strip_noise(text: str) -> str:
    """Remove <think> blocks (closed or dangling) and markdown fence markers."""
    t = _THINK.sub("", text)
    if "</think>" in t.lower():
        t = re.split(r"</think>", t, flags=re.I)[-1]
    open_at = t.lower().find("<think>")
    if open_at >= 0:  # unclosed reasoning block: nothing after it is a trustworthy answer
        t = t[:open_at]
    return _FENCE.sub("", t)


def iter_json_objects(text: str) -> Iterator[str]:
    """Yield outermost balanced `{...}` substrings, honouring JSON string quoting."""
    i, n = 0, len(text)
    while i < n:
        if text[i] != "{":
            i += 1
            continue
        end = _match_brace(text, i)
        if end is None:
            i += 1
            continue
        yield text[i : end + 1]
        i = end + 1


def _match_brace(text: str, start: int) -> int | None:
    depth, in_str, esc = 0, False, False
    for j in range(start, len(text)):
        ch = text[j]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return j
    return None


def parse_model_json(text: str | None, validate: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
    """Return the LAST candidate object that validates; raise ParseFailure otherwise."""
    if not text or not text.strip():
        raise ParseFailure(FailureReason.PARSE, "empty output")
    cleaned = strip_noise(text)
    candidates: list[dict[str, Any]] = []
    for raw in iter_json_objects(cleaned):
        try:
            obj = json.loads(raw)
        except ValueError:
            continue
        if isinstance(obj, dict):
            candidates.append(obj)
    if not candidates:
        raise ParseFailure(FailureReason.PARSE, "no JSON object found")
    last_err = ""
    for obj in reversed(candidates):
        try:
            return validate(obj)
        except ValueError as exc:
            last_err = str(exc)
    raise ParseFailure(FailureReason.SCHEMA, last_err)


def _number01(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError("confidence must be a number")
    if not 0.0 <= float(value) <= 1.0:
        raise ValueError("confidence outside [0,1]")
    return float(value)


def validate_triage(obj: dict[str, Any]) -> dict[str, Any]:
    """Strict schema for the triage agent; unknown keys are dropped."""
    category = obj.get("category")
    if category not in CATEGORIES:
        raise ValueError(f"bad category {category!r}")
    sev = Severity.parse(obj.get("severity"))
    if sev is None:
        raise ValueError(f"bad severity {obj.get('severity')!r}")
    rationale = obj.get("rationale", "")
    return {
        "category": category,
        "severity": sev,
        "confidence": _number01(obj.get("confidence")),
        "rationale": str(rationale)[:500] if isinstance(rationale, str) else "",
    }


def validate_verify(obj: dict[str, Any]) -> dict[str, Any]:
    """Strict schema for the verifier: `agree` must be a real boolean."""
    agree = obj.get("agree")
    if not isinstance(agree, bool):
        raise ValueError("agree must be a boolean")
    category = obj.get("category")
    if category not in CATEGORIES:
        raise ValueError(f"bad category {category!r}")
    sev = Severity.parse(obj.get("severity"))
    if sev is None:
        raise ValueError(f"bad severity {obj.get('severity')!r}")
    reason = obj.get("reason", "")
    return {
        "agree": agree,
        "category": category,
        "severity": sev,
        "reason": str(reason)[:500] if isinstance(reason, str) else "",
    }


def parse_triage(text: str | None, usage: dict[str, int] | None = None) -> TriageResult:
    """Parse model text into a TriageResult, or a failed result with a reason."""
    try:
        d = parse_model_json(text, validate_triage)
    except ParseFailure as exc:
        return TriageResult.failed(exc.reason)
    return TriageResult(usage=usage or {}, **d)


def parse_verify(text: str | None, usage: dict[str, int] | None = None) -> VerifyResult:
    """Parse model text into a VerifyResult, or a failed result with a reason."""
    try:
        d = parse_model_json(text, validate_verify)
    except ParseFailure as exc:
        return VerifyResult.failed(exc.reason)
    return VerifyResult(usage=usage or {}, **d)
