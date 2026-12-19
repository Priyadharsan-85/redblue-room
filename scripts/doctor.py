"""Pre-flight check before you record or submit:   python scripts/doctor.py

Answers four questions in about two seconds:
  1. Is the environment ready (Python, packages, ports)?
  2. Is Band configured (SDK installed, agent_config.yaml filled in)?
  3. Does Lyzr answer (optional)?
  4. Do the agents still pass a full local run against the vulnerable app?
"""
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

OK, BAD, WARN = "[ok]  ", "[FAIL]", "[warn]"
problems = 0


def line(tag: str, text: str) -> None:
    global problems
    if tag == BAD:
        problems += 1
    print(f"{tag} {text}")


def port_state(port: int) -> str:
    with socket.socket() as s:
        s.settimeout(0.4)
        return "in use" if s.connect_ex(("127.0.0.1", port)) == 0 else "free"


print("\n1. Environment")
line(OK if sys.version_info >= (3, 10) else BAD, f"Python {sys.version.split()[0]} (needs 3.10+)")
for mod in ("flask", "requests"):
    try:
        __import__(mod)
        line(OK, f"package {mod}")
    except ImportError:
        line(BAD, f"package {mod} missing: pip install -r requirements.txt")
from urllib.parse import urlparse  # noqa: E402

from redblue import config  # noqa: E402

_target_port = urlparse(config.TARGET_URL).port or 5050
for port, what in ((_target_port, f"test app '{config.PROFILE.name}'"), (5070, "dashboard")):
    line(OK, f"port {port} ({what}) is {port_state(port)}")

print("\n2. Band")
try:
    import band  # noqa: F401
    line(OK, "band-sdk is installed")
except ImportError:
    line(BAD, "band-sdk missing: pip install -r requirements-band.txt")
cfg = ROOT / "agent_config.yaml"
if not cfg.is_file():
    line(BAD, "agent_config.yaml not found: copy agent_config.example.yaml and paste the IDs and keys from Band")
else:
    try:
        import yaml
        data = yaml.safe_load(cfg.read_text()) or {}
        for role in ("red", "blue", "referee"):
            entry = data.get(role) or {}
            aid, key = str(entry.get("agent_id", "")), str(entry.get("api_key", ""))
            if not aid or not key or "<" in aid or "<" in key:
                line(BAD, f"agent_config.yaml: '{role}' still has placeholder values")
            else:
                line(OK, f"agent_config.yaml: '{role}' has an id and a key")
    except Exception as exc:
        line(BAD, f"agent_config.yaml could not be read: {exc}")
line(OK, "Band display names: " + ", ".join(f"{k}={v!r}" for k, v in config.NAMES.items())
     + "  (must match the names you gave the agents in Band)")

print("\n3. Lyzr (optional)")
from redblue.lyzr_client import LyzrClient  # noqa: E402
lz = LyzrClient()
if not lz.enabled:
    line(WARN, "LYZR_API_KEY / LYZR_AGENT_ID not set. The agents use built-in text. Put them in .env to use Lyzr.")
else:
    reply = lz.ask("Reply with the single word: ready", session="doctor")
    line(OK if reply else BAD, f"Lyzr agent answered: {reply[:60]!r}" if reply else "Lyzr did not answer (check the key and agent id)")

def healthy() -> bool:
    try:
        urllib.request.urlopen(config.TARGET_URL + "/healthz", timeout=1)
        return True
    except Exception:
        return False


def stop(p: subprocess.Popen) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
    else:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


print("\n4. Full local run (reset, attack, patch, challenge, verify)")
subprocess.run([sys.executable, str(ROOT / "scripts" / "reset.py")], capture_output=True)
target = None
try:
    if not healthy():
        env = {**os.environ, "TARGET_RELOAD": "1"}
        target = subprocess.Popen([sys.executable, str(config.APP_PATH)], cwd=ROOT, env=env, start_new_session=True,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            if healthy():
                break
            time.sleep(0.25)
    if not healthy():
        line(BAD, f"the test app did not start at {config.TARGET_URL}")
    else:
        r = subprocess.run([sys.executable, "-m", "redblue.local_runtime", "--quiet"], cwd=ROOT,
                           env={**os.environ, "DASHBOARD_URL": ""}, capture_output=True, text=True, timeout=180)
        line(OK if r.returncode == 0 else BAD,
             "local run ended VERIFIED" if r.returncode == 0 else "local run did not verify:\n" + (r.stdout + r.stderr)[-600:])
except subprocess.TimeoutExpired:
    line(BAD, "local run timed out")
finally:
    if target:
        stop(target)
    subprocess.run([sys.executable, str(ROOT / "scripts" / "reset.py")], capture_output=True)

print("\n" + ("All good." if not problems else f"{problems} thing(s) to fix before you record."))
sys.exit(1 if problems else 0)
