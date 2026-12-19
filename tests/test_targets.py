"""The agents are not hard-wired to one app: the full loop also runs against the Team Notes target.

Team Notes is built differently from Acme - different routes, parameter names, a form login that
returns an access token, `Authorization: Bearer` auth, and HTML (not JSON) search results - so a
green run here shows Red's recon/attacks and Blue's detection generalise.
"""
import asyncio
import json

from redblue.local_runtime import LocalRuntime
from redblue.patches import NOTES_PATCHES, apply_patch, current_level, make_diff, next_patch
from redblue.red import RedAgent
from redblue.targets import PROFILES


def test_notes_ladder_applies_to_its_source_in_order():
    src = PROFILES["notes"].pristine.read_text()
    for vuln, ladder in NOTES_PATCHES.items():
        s = src
        for rung in ladder:
            assert current_level(vuln, s, NOTES_PATCHES) == rung.level - 1
            assert next_patch(vuln, s, NOTES_PATCHES) == rung
            new = apply_patch(s, rung)
            assert new != s and make_diff(s, new).startswith("--- a/app.py")
            compile(new, "app.py", "exec")
            s = new
        assert next_patch(vuln, s, NOTES_PATCHES) is None


def test_red_discovers_notes_login_auth_style_and_object_route(notes_target):
    findings, recon = RedAgent(credentials=PROFILES["notes"].credentials).scan(notes_target["url"])
    assert {f["vuln_type"] for f in findings} == {"sqli", "xss", "idor"}
    assert recon["login_form"]["action"] == "/auth/login"
    assert recon["resource"] == "/api/v2/notes/"
    idor = next(f for f in findings if f["vuln_type"] == "idor")
    assert "Authorization: Bearer" in idor["evidence"]  # learned the header style on its own
    sqli = next(f for f in findings if f["vuln_type"] == "sqli")
    assert "PRIVATE" in sqli["evidence"].upper()  # read private notes it should not see


def test_full_loop_against_notes(notes_target):
    reports, work = notes_target["dir"] / "reports", notes_target["dir"] / "artifacts"
    rt = LocalRuntime(notes_target["url"], quiet=True, timeout=150, app_path=notes_target["app"],
                      log_path=notes_target["log"], work_dir=work, report_dir=reports,
                      profile=PROFILES["notes"])
    final = asyncio.run(rt.run())
    assert final is not None and final.body["verdict"] == "VERIFIED"
    rows = {r["type"]: r for r in final.body["findings"]}
    assert all(r["detected"] and r["fixed"] for r in rows.values())
    assert rows["xss"]["fixed_in_round"] == 2  # the weak XSS fix still needs the Referee's challenge

    patched = notes_target["app"].read_text()
    assert "html.escape(who" in patched and "LIKE ?" in patched and 'note["author"] != user' in patched

    report = json.loads(next(reports.glob("case-*.json")).read_text())
    assert report["verdict"] == "VERIFIED"
    # exploit material stays out of the room messages here too
    wire = "\n".join(m["wire"] for m in rt.transcript)
    for needle in ("<script", "onload", "OR '1'='1'", "PRIVATE-", "Bearer "):
        assert needle not in wire
