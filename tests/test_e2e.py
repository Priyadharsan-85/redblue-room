"""End-to-end: real HTTP target, real file patches, real hot-reload, three cooperating agents."""
import asyncio
import json
from pathlib import Path

from redblue.local_runtime import LocalRuntime
from redblue.red import RedAgent

ROOT = Path(__file__).resolve().parent.parent


def test_red_finds_all_three_vulnerabilities(target):
    findings, _ = RedAgent().scan(target["url"])
    assert {f["vuln_type"] for f in findings} == {"sqli", "xss", "idor"}
    sqli = next(f for f in findings if f["vuln_type"] == "sqli")
    assert "INTERNAL-" in sqli["evidence"]  # proves hidden rows leaked


def test_red_refuses_non_local_target():
    import pytest
    from redblue.guard import TargetNotAllowed
    with pytest.raises(TargetNotAllowed):
        RedAgent().scan("http://example.com")


def test_full_red_blue_referee_loop(target):
    before_repo_app = (ROOT / "target_app" / "app.py").read_text()
    reports, work = target["dir"] / "reports", target["dir"] / "artifacts"
    rt = LocalRuntime(target["url"], quiet=True, timeout=150, app_path=target["app"],
                      log_path=target["log"], work_dir=work, report_dir=reports)
    final = asyncio.run(rt.run())

    assert final is not None and final.body["verdict"] == "VERIFIED"
    rows = {r["type"]: r for r in final.body["findings"]}
    assert all(r["detected"] and r["fixed"] for r in rows.values())
    # the naive XSS patch was bypassed, so it needed a Referee challenge and a second round
    assert rows["xss"]["fixed_in_round"] == 2
    assert rows["sqli"]["fixed_in_round"] == 1 and rows["idor"]["fixed_in_round"] == 1
    assert any(m["type"] == "challenge" and m["from"] == "referee" for m in rt.transcript)

    # patches really landed in the target's source, and only there
    patched = target["app"].read_text()
    assert "html.escape(name" in patched and "LIKE ?" in patched and 'inv["owner"] != user' in patched
    assert (ROOT / "target_app" / "app.py").read_text() == before_repo_app

    # report + diffs written
    report = json.loads(next(reports.glob("case-*.json")).read_text())
    assert report["verdict"] == "VERIFIED" and report["rounds"] == 2
    assert list(work.glob("*/patch-r1-sqli.diff")) and list(work.glob("*/patch-r2-xss.diff"))


def test_fixed_app_resists_a_fresh_scan(target):
    """After the loop, an independent scan against the hardened target finds nothing."""
    rt = LocalRuntime(target["url"], quiet=True, timeout=150, app_path=target["app"], log_path=target["log"],
                      work_dir=target["dir"] / "a", report_dir=target["dir"] / "r")
    assert asyncio.run(rt.run()).body["verdict"] == "VERIFIED"
    findings, _ = RedAgent().scan(target["url"])
    assert findings == []
