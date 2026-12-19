"""Live dashboard + run controls.

    python dashboard/server.py        # http://127.0.0.1:5070 (also starts the vulnerable test app)

The server does three things:
  * receives events from the agents (POST /events) and streams them to the browser (GET /stream, SSE);
  * serves the single-file UI;
  * lets you run the whole demo from the browser: POST /api/run restores the vulnerable target,
    starts it if it is not running, and launches the three agents (local transport, no keys needed).
"""
import atexit
import hashlib
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, request, send_from_directory

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redblue import config, probe  # noqa: E402

STATIC = Path(__file__).parent / "static"
PORT = int(os.getenv("DASHBOARD_PORT", "5070"))
app = Flask(__name__)

_events: list[dict] = []
_subs: list["queue.Queue[dict]"] = []
_lock = threading.Lock()

_run = {"running": False, "error": None, "started": None}
# Cases seen on the event stream that have not reached a verdict yet: {case_id: last activity time}.
# A Band room run uses the same test app, so the dashboard must not reset or patch it underneath.
_active: dict[str, float] = {}
ACTIVE_STALE_S = 90  # a case with no events for this long is considered abandoned
_run_lock = threading.Lock()
_target_proc: subprocess.Popen | None = None


# --------------------------------------------------------------------- events
def _publish(ev: dict) -> None:
    with _lock:
        _events.append(ev)
        for q in list(_subs):
            q.put(ev)


def _clear_events() -> None:
    with _lock:
        _events.clear()
        for q in list(_subs):
            q.put({"kind": "reset"})


@app.before_request
def _same_origin_only():
    """Browsers attach Origin to cross-site POSTs. Refuse any that do not come from this dashboard."""
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin and urlparse(origin).netloc != request.host:
            return jsonify({"ok": False, "reason": "Cross-site request refused."}), 403
    return None


@app.get("/")
def index():
    return send_from_directory(STATIC, "index.html")


@app.get("/favicon.ico")
def favicon():
    return "", 204


def _case_of(ev: dict) -> str | None:
    data = ev.get("data") or {}
    return data.get("case_id") or (data.get("report") or {}).get("case_id")


def _track(ev: dict) -> None:
    case = _case_of(ev)
    if not case:
        return
    if ev.get("kind") == "verdict":
        _active.pop(case, None)
    else:
        _active[case] = time.time()


def _busy_case() -> str | None:
    """The case id of a room run that is still using the test app, if any."""
    now = time.time()
    with _lock:
        for case, seen in list(_active.items()):
            if now - seen > ACTIVE_STALE_S:
                _active.pop(case, None)
        return next(iter(_active), None)


def _room_busy_reason() -> str | None:
    case = _busy_case()
    if case and not _run["running"]:
        return (f"A Band room run ({case}) is using the test app. "
                "Wait for the Referee's verdict, then try again.")
    return None


@app.post("/events")
def add_event():
    ev = request.get_json(force=True, silent=True) or {}
    with _lock:
        _track(ev)
        if any(e.get("id") == ev.get("id") for e in _events[-50:]):
            return jsonify({"ok": True, "dup": True})
        _events.append(ev)
        for q in list(_subs):
            q.put(ev)
    return jsonify({"ok": True})


@app.get("/api/events")
def list_events():
    with _lock:
        return jsonify(_events)


@app.get("/stream")
def stream():
    q: "queue.Queue[dict]" = queue.Queue()
    with _lock:
        backlog = list(_events)
        _subs.append(q)

    def gen():
        try:
            for ev in backlog:
                yield f"data: {json.dumps(ev)}\n\n"
            while True:
                try:
                    yield f"data: {json.dumps(q.get(timeout=15))}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            with _lock:
                if q in _subs:
                    _subs.remove(q)

    return Response(gen(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})


# ------------------------------------------------------------ target + running
def _build_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]


def _health() -> dict | None:
    try:
        with urllib.request.urlopen(config.TARGET_URL + "/healthz", timeout=1) as r:
            return json.loads(r.read())
    except Exception:
        return None


def _restore_target() -> None:
    """Put the deliberately vulnerable source back and forget old audit-log entries."""
    shutil.copyfile(config.PRISTINE_APP, config.APP_PATH)
    config.LOG_PATH.unlink(missing_ok=True)


def _stop_proc(p: subprocess.Popen | None) -> None:
    if p is None or p.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
        return
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


atexit.register(lambda: _stop_proc(_target_proc))


def _ensure_target() -> bool:
    """Make sure the test app is up and running the pristine (vulnerable) source."""
    global _target_proc
    want = _build_of(config.ensure_app_file())
    if _health() is None:
        port = urlparse(config.TARGET_URL).port or 5050
        env = {**os.environ, "TARGET_PORT": str(port), "TARGET_RELOAD": "1"}
        _target_proc = subprocess.Popen(
            [sys.executable, str(config.APP_PATH)], cwd=ROOT, env=env, start_new_session=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 25
    while time.time() < deadline:
        h = _health()
        if h and h.get("build") == want:
            return True
        time.sleep(0.3)
    return False


def _do_run() -> None:
    try:
        _restore_target()
        _clear_events()
        if not _ensure_target():
            raise RuntimeError(f"The test app did not start at {config.TARGET_URL}. Check that the port is free.")
        env = {**os.environ, "DASHBOARD_URL": f"http://127.0.0.1:{PORT}"}
        proc = subprocess.run(
            [sys.executable, "-m", "redblue.local_runtime", "--quiet", "--target", config.TARGET_URL],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
        if "Traceback" in proc.stderr:
            raise RuntimeError(proc.stderr.strip().splitlines()[-1])
        if proc.returncode != 0:
            last = (proc.stderr.strip() or proc.stdout.strip() or "the run ended without a verdict").splitlines()[-1]
            raise RuntimeError(last.removeprefix("Result: ").strip())
    except Exception as exc:  # shown in the UI, never swallowed
        _run["error"] = str(exc)
        _publish({"id": f"err-{time.time()}", "ts": time.time(), "kind": "error", "role": "system",
                  "text": str(exc), "data": {}})
    finally:
        with _lock:
            _active.clear()  # this run owned the test app; nothing else can be mid-run
        _run["running"] = False


@app.post("/api/run")
def api_run():
    with _run_lock:
        if _run["running"]:
            return jsonify({"started": False, "reason": "A simulation is already running."}), 409
        busy = _room_busy_reason()
        if busy:
            return jsonify({"started": False, "reason": busy}), 409
        _run.update(running=True, error=None, started=time.time())
    threading.Thread(target=_do_run, daemon=True).start()
    return jsonify({"started": True}), 202


@app.post("/api/reset-target")
def api_reset_target():
    with _run_lock:
        if _run["running"]:
            return jsonify({"ok": False, "reason": "Wait for the running simulation to finish."}), 409
        busy = _room_busy_reason()
        if busy:
            return jsonify({"ok": False, "reason": busy}), 409
    _restore_target()
    _clear_events()
    return jsonify({"ok": True})


@app.post("/api/probe")
def api_probe():
    """Fire one hand-picked attack at the local test app and explain the result (see redblue/probe.py)."""
    if not config.PROFILE.probe_panel:
        return jsonify({"ok": False, "reason": f"The Try-it-yourself panel is written for the Acme app; "
                        f"this run targets '{config.PROFILE.name}'. Use Run simulation instead."}), 400
    if _run["running"]:
        return jsonify({"ok": False, "reason": "A simulation is running. Try again when it finishes."}), 409
    busy = _room_busy_reason()
    if busy:
        return jsonify({"ok": False, "reason": busy}), 409
    body = request.get_json(force=True, silent=True) or {}
    try:
        res = probe.run(config.TARGET_URL, str(body.get("kind", "")), body.get("value", ""))
    except probe.BadProbe as exc:
        return jsonify({"ok": False, "reason": str(exc)}), 400
    except Exception:
        return jsonify({"ok": False, "reason": "The test app did not answer. Start it with Run simulation."}), 502
    h = _health() or {}
    res["patched"] = h.get("build") not in (None, _build_of(config.PRISTINE_APP))
    return jsonify({"ok": True, **res})


@app.get("/api/status")
def api_status():
    h = _health()
    return jsonify({"running": _run["running"], "error": _run["error"], "room_case": _busy_case(),
                    "profile": {"name": config.PROFILE.name, "title": config.PROFILE.title,
                                "probe_panel": config.PROFILE.probe_panel},
                    "target": {"url": config.TARGET_URL, "up": h is not None,
                               "build": (h or {}).get("build")}})


def _boot_target() -> None:
    """Have the vulnerable test app up as soon as the dashboard opens, so 'Try it yourself' works before any run."""
    if _health() is None:
        _restore_target()
        _ensure_target()


if __name__ == "__main__":
    threading.Thread(target=_boot_target, daemon=True).start()
    app.run(host="127.0.0.1", port=PORT, threaded=True)
