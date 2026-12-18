"""Wire protocol shared by every transport (local bus and Band rooms).

A message is human-readable text followed by one fenced JSON block. People in a
Band room read the summary; agents parse the JSON envelope. Routing is done by
@mention (transport) and by the envelope's `to` field (logic), so an agent that
is merely CC'd never acts on a message that is not addressed to it.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

MSG_TYPES = (
    "scan_request",    # human  -> red     : "scan http://127.0.0.1:5050"
    "findings",        # red    -> blue    : what was exploited
    "retest_request",  # blue   -> red     : "I patched it, try again" (cc referee)
    "retest_result",   # red    -> referee : did the exploit still work?
    "challenge",       # referee-> blue    : "not fixed - here is the bypass"
    "final_report",    # referee-> human   : verdict
)

_FENCE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL)


def new_case_id() -> str:
    return "case-" + uuid.uuid4().hex[:8]


@dataclass
class Envelope:
    type: str
    case_id: str
    frm: str
    to: str
    round: int = 0
    body: dict[str, Any] = field(default_factory=dict)
    cc: list[str] = field(default_factory=list)
    requested_by: str = "human"
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Envelope":
        known = {k: data[k] for k in cls.__dataclass_fields__ if k in data}
        return cls(**known)


@dataclass
class Out:
    """An outgoing message: envelope + which roles to @mention + readable summary."""

    env: Envelope
    mentions: list[str]  # roles ("red"/"blue"/"referee") - transport maps to names
    summary: str
    extra_mention_names: list[str] = field(default_factory=list)  # e.g. the human
    # Full detail for the local dashboard only (payloads, evidence). Never sent to the room;
    # the room gets env.body, which has exploit material removed (see evidence.py).
    dashboard_body: dict[str, Any] | None = None


def render(env: Envelope, summary: str) -> str:
    return f"{summary}\n\n```json\n{json.dumps(env.to_dict(), separators=(',', ':'))}\n```"


def extract(text: str) -> Envelope | None:
    match = _FENCE.search(text or "")
    if not match:
        return None
    try:
        data = json.loads(match.group(1))
        if data.get("type") not in MSG_TYPES:
            return None
        return Envelope.from_dict(data)
    except (ValueError, TypeError):
        return None


_SCAN = re.compile(r"scan\s+(https?://\S+)", re.IGNORECASE)


def parse_human_scan(text: str, default_target: str) -> str | None:
    """A human types: '@Red Agent scan http://127.0.0.1:5050' (URL optional)."""
    if not re.search(r"\bscan\b", text or "", re.IGNORECASE):
        return None
    m = _SCAN.search(text)
    return m.group(1).rstrip(".,") if m else default_target
