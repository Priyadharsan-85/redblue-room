"""Local evidence store: attack payloads and raw evidence never leave this machine.

Room messages (Band, or the local bus) carry what the agents need to coordinate:
finding IDs, vulnerability types, endpoints, detections, patch titles and verdicts.
The live exploit material (payloads, evidence strings, reproduction commands, log
samples) is written to `artifacts/<case>/evidence-<name>.json` instead. All three
agents run on this machine, so each reads what it needs from there, and the local
dashboard is sent the full detail directly.

This is the same rule real security teams follow: working exploits do not get
pasted into a shared chat.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import config

# Keys that hold exploit material. They are stripped from every room message.
SENSITIVE = frozenset({"payload", "evidence", "repro", "nonce", "sample", "bypass_payload"})

_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


def _file(case_id: str, name: str, work_dir: Path | None) -> Path:
    if not (_SAFE_NAME.match(case_id) and _SAFE_NAME.match(name)):
        raise ValueError(f"bad evidence key: {case_id!r}/{name!r}")
    return Path(work_dir or config.WORK_DIR) / case_id / f"evidence-{name}.json"


def save(case_id: str, name: str, value: Any, work_dir: Path | None = None) -> Path:
    path = _file(case_id, name, work_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def load(case_id: str, name: str, default: Any = None, work_dir: Path | None = None) -> Any:
    path = _file(case_id, name, work_dir)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def redact(obj: Any) -> Any:
    """A copy of `obj` with every SENSITIVE key removed, at any depth."""
    if isinstance(obj, dict):
        return {k: redact(v) for k, v in obj.items() if k not in SENSITIVE}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj
