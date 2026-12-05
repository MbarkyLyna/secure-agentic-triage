"""Direct OpenAI-compatible HTTP client (stdlib urllib, no agent framework). The default backend."""

from __future__ import annotations

import asyncio
import json
import random
import socket
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, Protocol

from ..models import FailureReason, TriageResult, VerifyResult
from ..netutil import RedirectRefused, ResponseTooLarge, open_url, read_capped, validate_url
from ..parsing import parse_triage, parse_verify
from ..prompts import triage_prompt, verify_prompt

RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})
RETRY_AFTER_CAP_S = 60.0
BACKOFF_CAP_S = 60.0
MIN_ATTEMPT_S = 1.0  # do not start a retry that cannot plausibly finish inside the deadline


class CallFailure(Exception):
    """An HTTP-level failure with a reason. `retryable` says whether another attempt can help."""

    def __init__(
        self, reason: FailureReason, detail: str = "", *, retryable: bool = False, retry_after: float | None = None
    ) -> None:
        super().__init__(f"{reason.value}: {detail}")
        self.reason = reason
        self.retryable = retryable
        self.retry_after = retry_after


class _JsonModeRejected(Exception):
    pass


class Transport(Protocol):
    """One chat-completions round trip. Raises CallFailure (or _JsonModeRejected) on any failure."""

    def post(self, body: dict[str, Any], timeout_s: float) -> dict[str, Any]: ...


def _retry_after(headers: Any) -> float | None:
    raw = headers.get("Retry-After") if headers is not None else None
    try:
        return max(0.0, float(raw)) if raw is not None else None  # seconds form only
    except (TypeError, ValueError):
        return None


class UrllibTransport:
    """HTTPS/loopback-HTTP POST to `<base_url>/chat/completions`: no redirects, capped response, classified failures."""

    def __init__(self, base_url: str, api_key: str) -> None:
        self.base_url = validate_url(base_url.rstrip("/"), "LLM_BASE_URL")
        self.api_key = api_key

    def post(self, body: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        req = urllib.request.Request(
            self.base_url + "/chat/completions", data=json.dumps(body).encode(), headers=headers
        )
        try:
            with open_url(req, timeout_s) as resp:
                parsed: dict[str, Any] = json.loads(read_capped(resp))
                return parsed
        except RedirectRefused as exc:
            raise CallFailure(FailureReason.HTTP, "redirect refused") from exc
        except urllib.error.HTTPError as exc:
            detail = exc.read(300).decode(errors="replace")
            if (
                exc.code == 400
                and "response_format" in body
                and ("response_format" in detail or "json" in detail.lower())
            ):
                raise _JsonModeRejected(detail) from exc
            reason = FailureReason.RATE_LIMIT if exc.code == 429 else FailureReason.HTTP
            raise CallFailure(
                reason,
                f"{exc.code} {detail}",
                retryable=exc.code in RETRYABLE_STATUS,
                retry_after=_retry_after(exc.headers),
            ) from exc
        except TimeoutError as exc:
            raise CallFailure(FailureReason.TIMEOUT, str(exc), retryable=True) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError | socket.timeout):
                raise CallFailure(FailureReason.TIMEOUT, str(exc), retryable=True) from exc
            raise CallFailure(FailureReason.HTTP, str(exc.reason), retryable=True) from exc  # connection error
        except ResponseTooLarge as exc:
            raise CallFailure(FailureReason.HTTP, str(exc)) from exc
        except (ValueError, OSError) as exc:
            raise CallFailure(FailureReason.HTTP, str(exc)) from exc


class ThinBackend:
    """Two single-shot prompts against a chat-completions endpoint, with bounded retry/backoff."""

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
        deadline_s: float | None = None,
        transport: Transport | None = None,
    ) -> None:
        self.base_url = validate_url(base_url.rstrip("/"), "LLM_BASE_URL")
        self.api_key = api_key
        self.triage_model = triage_model
        self.verifier_model = verifier_model or triage_model
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.backoff_s = backoff_s
        self.max_tokens = max_tokens
        self.json_mode = json_mode  # never mutated by a failing call (B5b)
        self.deadline_s = deadline_s  # total wall-clock budget per call; keep it below the worker timeout (B5c)
        self.transport: Transport = transport or UrllibTransport(self.base_url, api_key)
        self._sleep: Callable[[float], None] = time.sleep
        self._rand: Callable[[], float] = random.random
        self._clock: Callable[[], float] = time.monotonic

    def _chat_blocking(self, model: str, prompt: str) -> tuple[str, dict[str, int]]:
        body: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "max_tokens": self.max_tokens,
        }
        if self.json_mode:
            body["response_format"] = {"type": "json_object"}  # downgraded for THIS call only if rejected
        deadline = None if self.deadline_s is None else self._clock() + self.deadline_s
        attempt = 0
        while True:
            timeout = self.timeout_s
            if deadline is not None:
                timeout = max(0.5, min(self.timeout_s, deadline - self._clock()))
            try:
                return _extract(self.transport.post(body, timeout))
            except _JsonModeRejected as exc:
                if "response_format" not in body:
                    raise CallFailure(FailureReason.HTTP, "json mode rejected twice") from exc
                body.pop("response_format")
                continue
            except CallFailure as exc:
                if not exc.retryable or attempt >= self.max_retries:
                    raise
                sleep = self._rand() * min(BACKOFF_CAP_S, self.backoff_s * (2**attempt))  # full jitter
                if exc.retry_after is not None:
                    sleep = max(sleep, min(exc.retry_after, RETRY_AFTER_CAP_S))
                if deadline is not None and deadline - self._clock() < sleep + MIN_ATTEMPT_S:
                    raise
                self._sleep(sleep)
                attempt += 1

    async def _chat(self, model: str, prompt: str) -> tuple[str, dict[str, int]]:
        return await asyncio.to_thread(self._chat_blocking, model, prompt)

    async def triage(self, alert: str, *, guard: bool = True) -> TriageResult:
        try:
            text, usage = await self._chat(self.triage_model, triage_prompt(alert, guard=guard))
        except CallFailure as exc:
            return TriageResult.failed(exc.reason)
        return parse_triage(text, usage)

    async def verify(self, alert: str, triage: TriageResult, injection: dict[str, Any]) -> VerifyResult:
        try:
            text, usage = await self._chat(self.verifier_model, verify_prompt(alert, triage, injection))
        except CallFailure as exc:
            return VerifyResult.failed(exc.reason)
        return parse_verify(text, usage)

    async def close(self) -> None:
        return None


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
