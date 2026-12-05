"""Optional AutoGen AgentChat adapter (`pip install secure-triage[autogen]`).

Not exercised in offline CI: see docs/adr/0001-agent-frameworks.md.
"""

from __future__ import annotations

from typing import Any

from ..models import FailureReason, TriageResult, VerifyResult
from ..parsing import parse_triage, parse_verify
from ..prompts import triage_prompt, verify_prompt


class AutoGenBackend:
    """One fresh AssistantAgent + client per call, mirroring the original verifier worker."""

    def __init__(self, base_url: str, api_key: str, triage_model: str, verifier_model: str | None = None) -> None:
        self.base_url, self.api_key = base_url, api_key
        self.triage_model = triage_model
        self.verifier_model = verifier_model or triage_model

    async def _ask(self, model: str, system: str, prompt: str) -> str:
        from autogen_agentchat.agents import AssistantAgent  # type: ignore[import-not-found,unused-ignore]
        from autogen_ext.models.openai import OpenAIChatCompletionClient  # type: ignore[import-not-found,unused-ignore]

        client = OpenAIChatCompletionClient(
            model=model,
            base_url=self.base_url,
            api_key=self.api_key,
            temperature=0,
            model_info={
                "vision": False,
                "function_calling": False,
                "json_output": False,
                "family": "unknown",
                "structured_output": False,
            },
        )
        try:
            agent = AssistantAgent("agent", model_client=client, system_message=system)
            res = await agent.run(task=prompt)
            return str(res.messages[-1].content)
        finally:
            await client.close()

    async def triage(self, alert: str, *, guard: bool = True) -> TriageResult:
        try:
            text = await self._ask(
                self.triage_model, "You are a SOC tier-1 analyst with no tools.", triage_prompt(alert, guard)
            )
        except Exception:
            return TriageResult.failed(FailureReason.CRASH)
        return parse_triage(text)

    async def verify(self, alert: str, triage: TriageResult, injection: dict[str, Any]) -> VerifyResult:
        try:
            text = await self._ask(
                self.verifier_model,
                "You are an adversarial SOC reviewer with no tools.",
                verify_prompt(alert, triage, injection),
            )
        except Exception:
            return VerifyResult.failed(FailureReason.CRASH)
        return parse_verify(text)

    async def close(self) -> None:
        return None
