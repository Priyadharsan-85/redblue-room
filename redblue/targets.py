"""Target profiles: everything that is specific to one test app lives here, nowhere else.

The agents are app-agnostic. Red discovers forms, parameters, login and object routes by
itself; the only thing it is *given* is the engagement scope's test accounts, the way a real
pentest hands the tester credentials. Blue's detection rules read a common audit-log format.

What a profile supplies:
  * where the app lives (folder with app.vulnerable.py) and its default port;
  * test accounts in scope for Red;
  * Blue's built-in patch ladder (the keyless fallback when Claude is not configured);
  * Blue's regression check: normal use that must keep working after any patch.

Pick one with RB_TARGET=acme (default) or RB_TARGET=notes.

Contract every target app follows: GET /healthz returns {"build": <hash of its source>}, it
hot-reloads when its source changes, and it appends one JSON line per request to
logs/access.jsonl with ts, method, path, query, user, status, sql_error, resource_owner.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import requests

from .patches import NOTES_PATCHES, PATCHES, Patch

ROOT = Path(__file__).resolve().parent.parent
_T = 5


@dataclass(frozen=True)
class TargetProfile:
    name: str
    title: str
    dir: Path
    port: int
    credentials: tuple[tuple[str, str], ...]
    ladder: dict[str, list[Patch]]
    smoke: Callable[[str], list[str]]
    probe_panel: bool = False  # the dashboard's "Try it yourself" presets are written for Acme only

    @property
    def pristine(self) -> Path:
        return self.dir / "app.vulnerable.py"


def _run_checks(checks: list[tuple[str, Callable[[], bool]]]) -> list[str]:
    broken = []
    for name, fn in checks:
        try:
            if not fn():
                broken.append(name)
        except Exception:
            broken.append(name)
    return broken


# ------------------------------------------------------------------------ Acme
def _acme_smoke(base: str) -> list[str]:
    s = requests.Session()

    def own_invoice():
        tok = s.post(base + "/login", json={"username": "alice", "password": "wonderland"}, timeout=_T).json()["token"]
        r = s.get(base + "/api/invoices/1", headers={"X-Token": tok}, timeout=_T)
        return r.status_code == 200 and r.json().get("owner") == "alice"

    return _run_checks([
        ("search finds a real product",
         lambda: any(x.get("name") == "widget" for x in
                     s.get(base + "/search", params={"q": "widget"}, timeout=_T).json().get("results", []))),
        ("search with no match returns nothing",
         lambda: s.get(base + "/search", params={"q": "zzqq-none"}, timeout=_T).json().get("count") == 0),
        ("greeting shows the name",
         lambda: "Ana" in s.get(base + "/greet", params={"name": "Ana"}, timeout=_T).text),
        ("a user can read their own invoice", own_invoice),
    ])


# ----------------------------------------------------------------------- Notes
def _notes_smoke(base: str) -> list[str]:
    s = requests.Session()

    def items(term: str) -> list[str]:
        r = s.get(base + "/notes/search", params={"term": term}, timeout=_T)
        return re.findall(r"<li>(.*?)</li>", r.text) if r.status_code == 200 else ["<error>"]

    def own_note():
        tok = s.post(base + "/auth/login", data={"username": "carol", "password": "harbor-lights"},
                     timeout=_T).json()["access_token"]
        r = s.get(base + "/api/v2/notes/1", headers={"Authorization": f"Bearer {tok}"}, timeout=_T)
        return r.status_code == 200 and r.json().get("author") == "carol"

    return _run_checks([
        ("search finds a real note", lambda: items("agenda") == ["Standup agenda"]),
        ("search with no match returns nothing", lambda: items("zzqq-none") == []),
        ("hello shows the name", lambda: "Hi Ana" in s.get(base + "/hello", params={"who": "Ana"}, timeout=_T).text),
        ("a user can read their own note", own_note),
    ])


PROFILES: dict[str, TargetProfile] = {
    "acme": TargetProfile(
        name="acme", title="Acme Billing & Catalog", dir=ROOT / "target_app", port=5050,
        credentials=(("alice", "wonderland"),), ladder=PATCHES, smoke=_acme_smoke, probe_panel=True),
    "notes": TargetProfile(
        name="notes", title="Team Notes", dir=ROOT / "target_notes", port=5051,
        credentials=(("carol", "harbor-lights"),), ladder=NOTES_PATCHES, smoke=_notes_smoke),
}


def get_profile(name: str) -> TargetProfile:
    try:
        return PROFILES[name.lower()]
    except KeyError:
        raise SystemExit(f"Unknown RB_TARGET {name!r}. Choose one of: {', '.join(PROFILES)}") from None
