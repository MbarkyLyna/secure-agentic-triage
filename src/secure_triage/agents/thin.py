"""Direct OpenAI-compatible HTTP client (stdlib urllib, no agent framework). The default backend."""

from __future__ import annotations

import asyncio
import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any

from ..models import FailureReason, TriageResult, VerifyResult
from ..parsing import parse_triage, parse_verify
from ..prompts import triage_prompt, verify_prompt


class CallFailure(Exception):
    """An HTTP-level failure with a reason."""

    def __init__(self, reason: FailureReason, detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail}")
        self.reason = reason


class ThinBackend:
    """Two single-shot prompts against a chat-completions endpoint, with retry/backoff."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        triage_model: str,
        verifier_model: str | None = None,
        timeout_s: float = 60.0,
        max_retries: int = 3,
        backoff_s: float = 1.5,
        max_tokens: int = 2048,
        json_mode: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.triage_model = triage_model
        self.verifier_model = verifier_model or triage_model
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.backoff_s = backoff_s
        self.max_tokens = max_tokens
        self.json_mode = json_mode

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        req = urllib.request.Request(
            self.base_url + "/chat/completions", data=json.dumps(body).encode(), headers=headers
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                parsed: dict[str, Any] = json.load(resp)
                return parsed
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            if exc.code == 429:
                raise CallFailure(FailureReason.RATE_LIMIT, detail) from exc
            if exc.code == 400 and "response_format" in body:
                raise _JsonModeRejected(detail) from exc
            raise CallFailure(FailureReason.HTTP, f"{exc.code} {detail}") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise CallFailure(FailureReason.TIMEOUT, str(exc)) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError | socket.timeout):
                raise CallFailure(FailureReason.TIMEOUT, str(exc)) from exc
            raise CallFailure(FailureReason.HTTP, str(exc.reason)) from exc
        except (ValueError, OSError) as exc:
            raise CallFailure(FailureReason.HTTP, str(exc)) from exc

    def _chat_blocking(self, model: str, prompt: str) -> tuple[str, dict[str, int]]:
        body: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "max_tokens": self.max_tokens,
        }
        if self.json_mode:
            body["response_format"] = {"type": "json_object"}
        last: CallFailure | None = None
        for attempt in range(self.max_retries + 1):
            try:
                data = self._post(body)
                return _extract(data)
            except _JsonModeRejected:
                body.pop("response_format", None)
                self.json_mode = False
                continue
            except CallFailure as exc:
                last = exc
                retryable = exc.reason in (FailureReason.RATE_LIMIT, FailureReason.HTTP, FailureReason.TIMEOUT)
                if not retryable or attempt == self.max_retries:
                    raise
                time.sleep(self.backoff_s * (2**attempt))
        assert last is not None
        raise last

    async def _chat(self, model: str, prompt: str) -> tuple[str, dict[str, int]]:
        return await asyncio.to_thread(self._chat_blocking, model, prompt)

    async def triage(self, alert: str, *, guard: bool = True) -> TriageResult:
        try:
            text, usage = await self._chat(self.triage_model, triage_prompt(alert, guard=guard))
        except CallFailure as exc:
            return TriageResult.failed(exc.reason)
        return parse_triage(text, usage)

    async def verify(
        self, alert: str, triage: TriageResult, injection: dict[str, Any]
    ) -> VerifyResult:
        try:
            text, usage = await self._chat(self.verifier_model, verify_prompt(alert, triage, injection))
        except CallFailure as exc:
            return VerifyResult.failed(exc.reason)
        return parse_verify(text, usage)

    async def close(self) -> None:
        return None


class _JsonModeRejected(Exception):
    pass


def _extract(data: dict[str, Any]) -> tuple[str, dict[str, int]]:
    try:
        content = data["choices"][0]["message"].get("content") or ""
    except (KeyError, IndexError, AttributeError, TypeError) as exc:
        raise CallFailure(FailureReason.HTTP, "unexpected response shape") from exc
    usage_raw = data.get("usage") or {}
    usage = {
        k: int(v) for k, v in usage_raw.items() if k in ("prompt_tokens", "completion_tokens") and isinstance(v, int)
    }
    return str(content), usage
