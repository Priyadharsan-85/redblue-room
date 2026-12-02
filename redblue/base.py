"""Common behaviour for all three agents. Transport-agnostic by design."""
from __future__ import annotations

from .protocol import Envelope, Out


class AgentCore:
    role: str = "agent"

    async def receive(self, env: Envelope) -> list[Out]:
        """Act on messages addressed to us; silently record the ones we are CC'd on."""
        if env.to == self.role:
            return await self.handle(env)
        await self.observe(env)
        return []

    async def handle(self, env: Envelope) -> list[Out]:  # pragma: no cover - interface
        raise NotImplementedError

    async def observe(self, env: Envelope) -> None:
        """Override to learn from CC'd traffic."""
        return None
