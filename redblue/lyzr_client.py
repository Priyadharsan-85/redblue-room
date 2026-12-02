"""Thin client for a Lyzr Studio agent (Inference v3 chat endpoint).

Optional. If LYZR_API_KEY / LYZR_AGENT_ID are not set the caller falls back to
built-in text, so the whole system still runs with zero credentials.
"""
from __future__ import annotations

import hashlib
import logging

import requests

from . import config

log = logging.getLogger("redblue.lyzr")


class LyzrClient:
    def __init__(self, api_key: str | None = None, agent_id: str | None = None, url: str | None = None):
        self.api_key = api_key if api_key is not None else config.LYZR_API_KEY
        self.agent_id = agent_id if agent_id is not None else config.LYZR_AGENT_ID
        self.url = url or config.LYZR_URL

    @property
    def enabled(self) -> bool:
        return bool(self.api_key and self.agent_id)

    def ask(self, message: str, session: str = "redblue") -> str | None:
        """Return the agent's reply text, or None on any failure (never raises)."""
        if not self.enabled:
            return None
        try:
            resp = requests.post(
                self.url,
                headers={"x-api-key": self.api_key, "Content-Type": "application/json"},
                json={
                    "user_id": "redblue-room",
                    "agent_id": self.agent_id,
                    "session_id": f"{self.agent_id}-{hashlib.md5(session.encode()).hexdigest()[:10]}",
                    "message": message,
                },
                timeout=30,
            )
            resp.raise_for_status()
            data = resp.json()
            text = data.get("response") if isinstance(data, dict) else None
            return str(text).strip() if text else None
        except Exception as exc:  # network, auth, shape - all non-fatal
            log.warning("Lyzr call failed: %s", exc)
            return None
