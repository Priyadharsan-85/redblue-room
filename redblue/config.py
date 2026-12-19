"""Central configuration. Everything is overridable through environment variables."""
import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    """Read KEY=VALUE lines from ./.env so people do not have to set environment variables by hand."""
    f = ROOT / ".env"
    if not f.is_file():
        return
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        val = val.strip().strip('"').strip("'")
        if val:  # an empty value in .env never overrides the real environment
            os.environ.setdefault(key.strip(), val)


_load_dotenv()

from .targets import get_profile  # noqa: E402  (after .env is loaded)


def _env(key: str, default: str) -> str:
    return os.getenv(key, default)


# Which test app this run is about (see redblue/targets.py): acme (default) or notes.
PROFILE = get_profile(_env("RB_TARGET", "acme"))
TARGET_URL = _env("RB_TARGET_URL", f"http://127.0.0.1:{PROFILE.port}")
APP_PATH = Path(_env("RB_APP_PATH", str(PROFILE.dir / "app.py")))
LOG_PATH = Path(_env("RB_LOG_PATH", str(PROFILE.dir / "logs" / "access.jsonl")))
WORK_DIR = Path(_env("RB_WORK_DIR", str(ROOT / "artifacts")))
REPORT_DIR = Path(_env("RB_REPORT_DIR", str(ROOT / "reports")))
DASHBOARD_URL = _env("DASHBOARD_URL", "http://127.0.0.1:5070")
MAX_ROUNDS = int(_env("RB_MAX_ROUNDS", "3"))
RELOAD_TIMEOUT = float(_env("RB_RELOAD_TIMEOUT", "25"))

PRISTINE_APP = PROFILE.pristine
# Test accounts the engagement scope grants Red (it also picks up any it finds on the app's pages).
SCOPE_CREDENTIALS = PROFILE.credentials


def ensure_app_file() -> Path:
    """The running copy of the test app (<target>/app.py) is not in git, because Blue rewrites it
    on every run. Create it from the pristine source when it is missing."""
    if not APP_PATH.exists():
        APP_PATH.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PRISTINE_APP, APP_PATH)
    return APP_PATH


# Display names registered in Band. Mentions resolve against these.
NAMES = {
    "red": _env("BAND_NAME_RED", "Red Agent"),
    "blue": _env("BAND_NAME_BLUE", "Blue Agent"),
    "referee": _env("BAND_NAME_REFEREE", "Referee Agent"),
}

# Blue's patch writer: "auto" uses Claude when Anthropic credentials are set, else the built-in ladder.
PATCHER = _env("RB_PATCHER", "auto")
LLM_MODEL = _env("RB_LLM_MODEL", "claude-opus-5-5")
LLM_EFFORT = _env("RB_LLM_EFFORT", "high")

# Optional Lyzr enrichment (Blue remediation advice + Referee executive summary).
LYZR_API_KEY = _env("LYZR_API_KEY", "")
LYZR_AGENT_ID = _env("LYZR_AGENT_ID", "")
LYZR_URL = _env("LYZR_URL", "https://agent-prod.studio.lyzr.ai/v3/inference/chat/")
