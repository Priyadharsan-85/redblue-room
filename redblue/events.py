"""Fire-and-forget event stream to the dashboard (ordered, never blocks agents)."""
from __future__ import annotations

import queue
import threading
import time
import uuid

import requests

from . import config

_q: "queue.Queue[dict]" = queue.Queue()
_started = False
_lock = threading.Lock()
_disabled = False


def _worker() -> None:
    while True:
        item = _q.get()
        try:
            requests.post(f"{config.DASHBOARD_URL}/events", json=item, timeout=1.5)
        except Exception:
            pass  # the dashboard is optional
        finally:
            _q.task_done()


def _ensure_worker() -> None:
    global _started
    with _lock:
        if not _started:
            threading.Thread(target=_worker, daemon=True).start()
            _started = True


def emit(kind: str, role: str, text: str, data: dict | None = None) -> None:
    """kind: message | status | patch | verdict"""
    if _disabled:
        return
    _ensure_worker()
    _q.put(
        {
            "id": uuid.uuid4().hex[:10],
            "ts": time.time(),
            "kind": kind,
            "role": role,
            "text": text,
            "data": data or {},
        }
    )


def flush(timeout: float = 3.0) -> None:
    """Best-effort drain, used at the end of a run."""
    end = time.time() + timeout
    while time.time() < end and _q.unfinished_tasks:
        time.sleep(0.05)


def disable() -> None:
    global _disabled
    _disabled = True


def message(env, summary: str, mentions: list[str], body: dict | None = None) -> None:
    """Announce a room message (used by every transport). `body` overrides env.body with the
    full local detail for the dashboard; the room itself only ever sees env.body."""
    emit("message", env.frm, summary, {
        "type": env.type, "to": env.to, "mentions": mentions, "round": env.round,
        "case_id": env.case_id, "body": env.body if body is None else body,
    })
