"""Band transport: each agent is a real Band participant in a shared room.

Uses the official `band-sdk`. The agent logic (red.py / blue.py / referee.py) is
identical to the local run - this file only translates between Band room
messages and our envelope protocol:

  Band message --extract--> Envelope --core.receive--> [Out] --send_message(@mentions)--> room

Run one agent per process, or all three in one process:

    python -m redblue.band_runtime red
    python -m redblue.band_runtime all
"""
from __future__ import annotations

import argparse
import asyncio
import logging
from typing import Any

import requests

from . import config, events
from .protocol import Out, extract, parse_human_scan, render
from .red import make_scan_request

log = logging.getLogger("redblue.band")

try:  # band-sdk is optional for the local demo
    from band import Agent, configure_logging
    from band.core import SimpleAdapter
    _BAND = True
except Exception:  # pragma: no cover
    SimpleAdapter = object  # type: ignore[assignment,misc]
    _BAND = False


def _dashboard_simulation_running() -> bool:
    """True while the dashboard's own simulation is resetting and patching the shared test app."""
    if not config.DASHBOARD_URL:
        return False
    try:
        return bool(requests.get(f"{config.DASHBOARD_URL}/api/status", timeout=2).json().get("running"))
    except Exception:
        return False  # no dashboard: nothing to clash with


class BandAgentAdapter(SimpleAdapter):  # type: ignore[misc]
    """Bridges one AgentCore into a Band room."""

    SUPPORTED_EMIT: frozenset = frozenset()
    SUPPORTED_CAPABILITIES: frozenset = frozenset()

    def __init__(self, core, role: str):
        if _BAND:
            super().__init__()
        self.core = core
        self.role = role

    def _names(self, out: Out) -> list[str]:
        return [config.NAMES[r] for r in out.mentions] + list(out.extra_mention_names)

    async def on_message(self, msg, tools, history: Any, participants_msg, contacts_msg,
                         *, is_session_bootstrap: bool, room_id: str) -> None:
        text = getattr(msg, "content", "") or ""
        sender = getattr(msg, "sender_name", None) or "human"
        env = extract(text)

        # A person talking to Red in plain language: "@Red Agent scan http://127.0.0.1:5050"
        if env is None and self.role == "red":
            target = parse_human_scan(text, config.TARGET_URL)
            if target and _dashboard_simulation_running():
                await tools.send_message(
                    "Red here. The dashboard simulation is using the test app right now. "
                    "Send the scan again once it shows a verdict.", mentions=[sender])
                return
            if target:
                env = make_scan_request(target, requested_by=sender)
                events.message(env, f"@Red Agent scan {target}", ["red"])
        if env is None:
            await tools.no_reply("not a protocol message")
            return

        outs = await self.core.receive(env)
        if not outs:
            await tools.no_reply("observed")
            return
        for out in outs:
            names = self._names(out)
            if not names:  # Band requires at least one mention on a text message
                names = [config.NAMES["red"]]
            await tools.send_message(render(out.env, out.summary), mentions=names)
            events.message(out.env, out.summary, out.mentions, out.dashboard_body)


def _core_for(role: str):
    from .blue import BlueAgent
    from .red import RedAgent
    from .referee import RefereeAgent
    return {"red": RedAgent, "blue": BlueAgent, "referee": RefereeAgent}[role]()


async def run_role(role: str, config_path: str | None = None) -> None:
    if not _BAND:
        raise SystemExit("band-sdk is not installed. Run: pip install -r requirements-band.txt")
    adapter = BandAgentAdapter(_core_for(role), role)
    async with Agent.from_config(role, adapter=adapter, config_path=config_path) as agent:
        log.info("%s connected to Band as %r", role, config.NAMES[role])
        await agent.run_forever()


async def run_all(config_path: str | None = None) -> None:
    await asyncio.gather(*(run_role(r, config_path) for r in ("red", "blue", "referee")))


def main() -> None:
    ap = argparse.ArgumentParser(description="Run Red/Blue/Referee as Band agents.")
    ap.add_argument("role", choices=["red", "blue", "referee", "all"])
    ap.add_argument("--config", default=None, help="path to agent_config.yaml (default: ./agent_config.yaml)")
    args = ap.parse_args()
    if _BAND:
        configure_logging(logging.INFO)
    config.ensure_app_file()
    asyncio.run(run_all(args.config) if args.role == "all" else run_role(args.role, args.config))


if __name__ == "__main__":
    main()
