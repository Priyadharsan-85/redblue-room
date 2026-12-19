"""One-command demo: reset -> start target + dashboard -> run the agents -> print the report.

    python scripts/demo.py            # runs the loop, then keeps the dashboard open
    python scripts/demo.py --no-keep  # exit when finished (CI / tests)
"""
import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redblue import config, events  # noqa: E402


def wait_http(url: str, timeout: float = 15) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=1)
            return True
        except Exception:
            time.sleep(0.3)
    return False


def start(cmd: list[str], env: dict) -> subprocess.Popen:
    return subprocess.Popen(cmd, cwd=ROOT, env={**os.environ, **env}, start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop(p: subprocess.Popen) -> None:
    """Kill the process and its reloader child (works on Windows and POSIX)."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
        return
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-keep", action="store_true", help="exit instead of keeping the dashboard alive")
    ap.add_argument("--port", default=None, help="test app port (default: the active profile's port)")
    args = ap.parse_args()

    config.ensure_app_file()
    port = args.port or str(urlparse(config.TARGET_URL).port or config.PROFILE.port)
    subprocess.run([sys.executable, str(ROOT / "scripts" / "reset.py")], check=True)
    target = f"http://127.0.0.1:{port}"
    procs = [
        start([sys.executable, "dashboard/server.py"], {}),
        start([sys.executable, str(config.APP_PATH)], {"TARGET_PORT": port, "RB_TARGET": config.PROFILE.name}),
    ]
    try:
        if not (wait_http(config.DASHBOARD_URL) and wait_http(target + "/healthz")):
            print("Could not start the dashboard/target. Are ports 5050/5070 free?", file=sys.stderr)
            return 2
        print(f"Dashboard: {config.DASHBOARD_URL}   Target: {target}\n")
        from redblue.local_runtime import LocalRuntime
        import asyncio
        final = asyncio.run(LocalRuntime(target).run())
        events.flush()
        ok = bool(final and final.body.get("verdict") == "VERIFIED")
        print(f"\nResult: {final.body.get('verdict') if final else 'NO FINAL REPORT'}")
        if final:
            print(f"Report: reports/{final.case_id}.md")
        if ok and not args.no_keep:
            print(f"\nDashboard stays up at {config.DASHBOARD_URL} - press Ctrl+C to stop.")
            while True:
                time.sleep(1)
        return 0 if ok else 1
    except KeyboardInterrupt:
        return 0
    finally:
        for p in procs:
            stop(p)
        # leave the repo ready for the next run: vulnerable target restored, reports kept
        shutil.copyfile(config.PRISTINE_APP, config.APP_PATH)


if __name__ == "__main__":
    raise SystemExit(main())
