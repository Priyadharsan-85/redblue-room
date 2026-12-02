"""Restore the deliberately vulnerable target and wipe logs/artifacts/reports.

    python scripts/reset.py
"""
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redblue import config  # noqa: E402


def main() -> None:
    pristine = ROOT / "target_app" / "app.vulnerable.py"
    shutil.copyfile(pristine, config.APP_PATH)
    config.LOG_PATH.unlink(missing_ok=True)
    for d in (config.WORK_DIR, config.REPORT_DIR):
        if d.exists():
            for p in d.iterdir():
                shutil.rmtree(p) if p.is_dir() else p.unlink()
    print("Target restored to its vulnerable state; logs, artifacts and reports cleared.")


if __name__ == "__main__":
    main()
