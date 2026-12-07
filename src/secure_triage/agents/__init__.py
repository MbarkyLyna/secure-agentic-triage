"""Agent backends. `make_backend` builds one from a spec string (thin | crewai | autogen | mock[:scenario])."""

from __future__ import annotations

import os

from .base import AgentBackend
from .thin import Transport


def make_backend(
    spec: str, role_model: str | None = None, transport: Transport | None = None, rpm: float | None = None
) -> AgentBackend:
    """Create a backend inside the current process (used by the worker and by in-process tests).

    Connection details come from LLM_API_KEY / LLM_BASE_URL; models from TRIAGE_MODEL / VERIFIER_MODEL
    (or `role_model` when given).
    """
    name, _, arg = spec.partition(":")
    if name == "mock":
        from .mock import MockBackend

        return MockBackend(arg or "keyword")
    base = os.environ.get("LLM_BASE_URL", "https://openrouter.ai/api/v1")
    key = os.environ.get("LLM_API_KEY", "")
    tri = role_model or os.environ.get("TRIAGE_MODEL") or os.environ.get("LLM_MODEL", "")
    ver = os.environ.get("VERIFIER_MODEL") or tri
    if name == "thin":
        from .thin import ThinBackend

        call_timeout = float(os.environ.get("TRIAGE_CALL_TIMEOUT", "120"))
        return ThinBackend(
            base,
            key,
            tri,
            ver,
            max_tokens=int(os.environ.get("TRIAGE_MAX_TOKENS", "2048")),
            deadline_s=max(5.0, call_timeout - 10.0),
            transport=transport,
            rpm=float(os.environ.get("TRIAGE_RPM", "0")) if rpm is None else rpm,
            rate_limit_backoff_s=5.0,  # free/shared pools: wait 5 s, 10 s, 20 s ... (capped at 60 s)
            rate_limit_retries=6,
        )
    if name == "crewai":
        from .crewai_backend import CrewAIBackend

        return CrewAIBackend(base, key, tri, ver)
    if name == "autogen":
        from .autogen_backend import AutoGenBackend

        return AutoGenBackend(base, key, tri, ver)
    raise ValueError(f"unknown backend {spec!r}")
