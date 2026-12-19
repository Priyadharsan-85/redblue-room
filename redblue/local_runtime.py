"""In-process transport: the same three agents, wired over asyncio queues.

This is the zero-credentials path (`make demo`). The agents are byte-for-byte the
ones that run inside Band rooms - only the message transport differs.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys

from . import config, events
from .blue import BlueAgent
from .protocol import Envelope, Out, render
from .red import RedAgent, make_scan_request
from .referee import RefereeAgent

if os.name == "nt":  # enable ANSI colours in the Windows console
    os.system("")

COLOR = {"red": "\033[91m", "blue": "\033[94m", "referee": "\033[93m", "human": "\033[92m"}
ICON = {"red": "RED    ", "blue": "BLUE   ", "referee": "REFEREE", "human": "HUMAN  "}
RESET = "\033[0m"


def _pretty(frm: str, to: str, kind: str, text: str, quiet: bool) -> None:
    if quiet:
        return
    c = COLOR.get(frm, "")
    first, *rest = text.split("\n")
    print(f"{c}[{ICON.get(frm, frm)}] -> {to} ({kind}){RESET} {re.sub(r'`', '', first)}")
    for line in rest:
        if line.strip():
            print(f"{c}            {RESET}{re.sub(r'[`*]', '', line)}")


class LocalRuntime:
    def __init__(self, target: str | None = None, requested_by: str = "demo-user",
                 quiet: bool = False, timeout: float = 240.0, app_path=None, log_path=None,
                 work_dir=None, report_dir=None, patcher=None, profile=None):
        self.target = target or config.TARGET_URL
        self.requested_by = requested_by
        self.quiet = quiet
        self.timeout = timeout
        profile = profile or config.PROFILE
        self.cores = {
            "red": RedAgent(work_dir=work_dir, credentials=profile.credentials),
            "blue": BlueAgent(app_path=app_path, log_path=log_path, work_dir=work_dir, patcher=patcher,
                              profile=profile),
            "referee": RefereeAgent(report_dir=report_dir, work_dir=work_dir),
        }
        self.queues: dict[str, asyncio.Queue] = {r: asyncio.Queue() for r in self.cores}
        self.transcript: list[dict] = []
        self.final: Envelope | None = None
        self._done = asyncio.Event()

    def _announce(self, frm: str, to: str, env: Envelope, summary: str, mentions: list[str],
                  dashboard_body: dict | None = None) -> None:
        # "wire" is exactly what a Band room would receive for this message.
        self.transcript.append({"from": frm, "to": to, "type": env.type, "round": env.round, "summary": summary,
                                "wire": render(env, summary)})
        events.message(env, summary, mentions, dashboard_body)
        _pretty(frm, to, env.type, summary, self.quiet)

    async def _worker(self, role: str) -> None:
        core = self.cores[role]
        while True:
            env: Envelope = await self.queues[role].get()
            try:
                outs: list[Out] = await core.receive(env)
            except Exception as exc:  # surface agent crashes instead of hanging
                events.emit("status", role, f"ERROR: {exc!r}")
                _pretty(role, "-", "error", repr(exc), self.quiet)
                self.final = Envelope(type="final_report", case_id=env.case_id, frm=role, to="human",
                                      body={"verdict": "ERROR", "error": repr(exc)})
                self._done.set()
                continue
            for out in outs:
                self._announce(out.env.frm, out.env.to, out.env, out.summary, out.mentions, out.dashboard_body)
                if out.env.type == "final_report":
                    self.final = out.env
                    self._done.set()
                for r in out.mentions:
                    self.queues[r].put_nowait(out.env)

    async def run(self) -> Envelope | None:
        tasks = [asyncio.create_task(self._worker(r)) for r in self.cores]
        req = make_scan_request(self.target, self.requested_by)
        self._announce("human", "red", req, f"@Red Agent scan {self.target}", ["red"])
        self.queues["red"].put_nowait(req)
        try:
            await asyncio.wait_for(self._done.wait(), self.timeout)
        except asyncio.TimeoutError:
            print("Timed out waiting for the final report", file=sys.stderr)
        finally:
            for t in tasks:
                t.cancel()
            events.flush()
        return self.final


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the Red/Blue/Referee loop in-process.")
    ap.add_argument("--target", default=config.TARGET_URL)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    config.ensure_app_file()
    final = asyncio.run(LocalRuntime(args.target, quiet=args.quiet).run())
    verdict = final.body.get("verdict") if final else None
    if verdict == "NO_FINDINGS":
        print(f"\nResult: NO_FINDINGS - nothing exploitable at {args.target}. "
              "Already patched? Run `python scripts/reset.py` first.", file=sys.stderr)
        return 1
    if verdict != "VERIFIED":
        print(f"\nResult: not verified ({verdict or 'no final report'})", file=sys.stderr)
        return 1
    print(f"\n{COLOR['human']}Result: VERIFIED{RESET} - report in reports/{final.case_id}.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
