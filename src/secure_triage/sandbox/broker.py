"""Parent-side LLM broker (H2): the API key and the network live here, never in the worker.

A worker (for the `thin` backend) sends `{"op":"llm_http","body":{...}}`; the broker validates the body, forwards it
through the transport (fixed destination: LLM_BASE_URL + /chat/completions, B5 rules) and answers
`{"ok":true,"data":{...}}` or `{"ok":false,"reason":"HTTP|RATE_LIMIT|TIMEOUT",...}`.
One broker instance serves one worker, so the per-request call budget is per worker.
"""

from __future__ import annotations

import json
from typing import Any

from ..agents.thin import CallFailure, Transport, _JsonModeRejected
from ..models import FailureReason

MAX_BODY_BYTES = 64 * 1024
MAX_TOKENS_CAP = 8192
ALLOWED_KEYS = frozenset({"model", "messages", "temperature", "max_tokens", "response_format"})


def _refuse(detail: str) -> dict[str, Any]:
    return {"ok": False, "reason": FailureReason.HTTP.value, "detail": f"broker refused: {detail}", "retryable": False}


class LlmBroker:
    def __init__(self, transport: Transport, allowed_models: set[str], max_calls_per_request: int = 8) -> None:
        self.transport = transport
        self.allowed_models = {m for m in allowed_models if m}
        self.max_calls = max_calls_per_request
        self._calls = 0

    def begin_request(self) -> None:
        """Reset the call budget; the parent calls this once per worker request."""
        self._calls = 0

    def _validate(self, body: Any) -> str | None:
        if not isinstance(body, dict):
            return "body is not an object"
        if set(body) - ALLOWED_KEYS:
            return f"unexpected keys {sorted(set(body) - ALLOWED_KEYS)}"
        if body.get("model") not in self.allowed_models:
            return "model not allowed"
        msgs = body.get("messages")
        if not isinstance(msgs, list) or not msgs:
            return "messages must be a non-empty list"
        if not all(
            isinstance(m, dict) and isinstance(m.get("role"), str) and isinstance(m.get("content"), str) for m in msgs
        ):
            return "malformed message"
        mt = body.get("max_tokens", 0)
        if not isinstance(mt, int) or isinstance(mt, bool) or not 0 <= mt <= MAX_TOKENS_CAP:
            return "max_tokens out of range"
        if len(json.dumps(body)) > MAX_BODY_BYTES:
            return "body too large"
        return None

    def handle(self, body: Any, timeout_s: float) -> dict[str, Any]:
        problem = self._validate(body)
        if problem:
            return _refuse(problem)
        if self._calls >= self.max_calls:
            return _refuse("call budget exhausted")
        self._calls += 1
        try:
            return {"ok": True, "data": self.transport.post(body, timeout_s)}
        except _JsonModeRejected as exc:
            return {
                "ok": False,
                "reason": FailureReason.HTTP.value,
                "detail": str(exc)[:300],
                "json_mode_rejected": True,
            }
        except CallFailure as exc:
            return {
                "ok": False,
                "reason": exc.reason.value if exc.reason.value in ("HTTP", "RATE_LIMIT", "TIMEOUT") else "HTTP",
                "detail": str(exc)[:300],
                "retryable": exc.retryable,
                "retry_after": exc.retry_after,
            }
