"""Backend interface shared by the thin client, framework adapters and test fakes."""

from __future__ import annotations

from typing import Any, Protocol

from ..models import TriageResult, VerifyResult


class AgentBackend(Protocol):
    """Anything that can triage an (already pseudonymized) alert and verify a verdict."""

    async def triage(self, alert: str, *, guard: bool = True) -> TriageResult: ...

    async def verify(
        self, alert: str, triage: TriageResult, injection: dict[str, Any]
    ) -> VerifyResult: ...

    async def close(self) -> None: ...
