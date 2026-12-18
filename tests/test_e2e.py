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
    pristine = ROOT / "target_app" / "app.vulnerable.py"
    before_pristine = pristine.read_text()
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
    assert pristine.read_text() == before_pristine  # the pristine source is never patched

    # exploit material never went into a room message, but is kept locally for the agents
    wire = "\n".join(m["wire"] for m in rt.transcript)
    for needle in ("<script", "onerror", "onload", "OR '1'='1'", "OR 1=1", "INTERNAL-", "X-Token", "curl "):
        assert needle not in wire, f"{needle!r} leaked into a room message"
    case_dir = next(work.glob("case-*"))
    stored = json.loads((case_dir / "evidence-findings.json").read_text())
    assert all(f.get("payload") and f.get("evidence") for f in stored)
    assert (case_dir / "evidence-retest-r1.json").exists() and (case_dir / "evidence-retest-r2.json").exists()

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


def test_scanning_an_already_fixed_app_says_no_findings(target):
    """A second run against a patched app must not claim issues are 'unresolved'."""
    kw = dict(quiet=True, timeout=150, app_path=target["app"], log_path=target["log"])
    first = asyncio.run(LocalRuntime(target["url"], work_dir=target["dir"] / "a1", report_dir=target["dir"] / "r1",
                                     **kw).run())
    assert first.body["verdict"] == "VERIFIED"
    second = asyncio.run(LocalRuntime(target["url"], work_dir=target["dir"] / "a2", report_dir=target["dir"] / "r2",
                                      **kw).run())
    assert second.body["verdict"] == "NO_FINDINGS"
    assert "remain exploitable" not in second.body["summary"]
