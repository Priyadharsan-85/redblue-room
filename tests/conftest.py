import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Tests are deterministic and keyless: Blue uses its built-in patch ladder unless a test
# passes an LLMPatcher explicitly (with a fake client).
os.environ["RB_PATCHER"] = "ladder"

from redblue import events  # noqa: E402

events.disable()  # tests never talk to a dashboard


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _kill(proc) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


@pytest.fixture()
def target(tmp_path):
    """A private copy of the vulnerable app on a free port, with its own log file."""
    app = tmp_path / "app.py"
    shutil.copyfile(ROOT / "target_app" / "app.vulnerable.py", app)
    log = tmp_path / "access.jsonl"
    port = _free_port()
    env = {**os.environ, "TARGET_PORT": str(port), "TARGET_LOG": str(log), "TARGET_RELOAD": "1"}
    proc = subprocess.Popen([sys.executable, str(app)], env=env, start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            urllib.request.urlopen(url + "/healthz", timeout=1)
            break
        except Exception:
            time.sleep(0.25)
    else:
        _kill(proc)
        pytest.fail("target app did not start")
    yield {"url": url, "app": app, "log": log, "dir": tmp_path}
    _kill(proc)
