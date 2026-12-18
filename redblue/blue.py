"""Blue agent: detects Red's attacks in the target's audit log, then patches the code."""
from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from urllib.parse import unquote_plus

import requests

from . import config, evidence, events
from .base import AgentCore
from .lyzr_client import LyzrClient
from .patches import PATCHES, apply_patch, current_level, make_diff, next_patch
from .protocol import Envelope, Out


# ------------------------------------------------------------ detection rules
def _q(e: dict) -> str:
    return unquote_plus(e.get("query", ""))


RULES = {
    "sqli": ("SQLI-001", "SQL metacharacters/keywords in query string, or database error raised",
             lambda e: bool(e.get("sql_error")) or bool(re.search(
                 r"(?i)('\s*(or|and|union|;)\b)|(--)|(union\s+select)|(\bor\s+1\s*=\s*1)|(/\*.*?\*/)", _q(e)))),
    "xss": ("XSS-001", "HTML/script markup or event-handler attributes in a request parameter",
            lambda e: bool(re.search(r"(?i)<\s*(script|img|svg|iframe|body)|\bon\w+\s*=|javascript:", _q(e)))),
    "idor": ("IDOR-001", "Authenticated user requested an object owned by a different user",
             lambda e: bool(e.get("user") and e.get("resource_owner") and e["user"] != e["resource_owner"])),
}


def read_log(path: Path, since: float) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("ts", 0) >= since:
            out.append(e)
    return out


def detect(findings: list[dict], log: list[dict]) -> list[dict]:
    detections = []
    for f in findings:
        rule_id, desc, test = RULES[f["vuln_type"]]
        prefix = f["endpoint"].split("{")[0]
        hits = [e for e in log if e["path"].startswith(prefix) and test(e)]
        sample = None
        if hits:
            e = hits[0]
            q = _q(e)[:80]
            sample = f"{e['method']} {e['path']}{'?' + q if q else ''} -> {e['status']} (user={e.get('user')})"
        detections.append({
            "finding_id": f["id"], "rule": rule_id, "rule_description": desc,
            "detected": bool(hits), "hits": len(hits), "sample": sample,
        })
    return detections


class BlueAgent(AgentCore):
    role = "blue"

    def __init__(self, app_path: Path | None = None, log_path: Path | None = None,
                 work_dir: Path | None = None, lyzr: LyzrClient | None = None):
        self.app_path = Path(app_path or config.APP_PATH)
        self.log_path = Path(log_path or config.LOG_PATH)
        self.work_dir = Path(work_dir or config.WORK_DIR)
        self.lyzr = lyzr or LyzrClient()
        self.cases: dict[str, dict] = {}

    # ------------------------------------------------------------ helpers
    def _build(self, target: str) -> str | None:
        try:
            return requests.get(f"{target}/healthz", timeout=3).json().get("build")
        except Exception:
            return None

    def _wait_reload(self, target: str, old_build: str | None) -> str | None:
        deadline = time.time() + config.RELOAD_TIMEOUT
        while time.time() < deadline:
            b = self._build(target)
            if b and b != old_build:
                return b
            time.sleep(0.4)
        return None

    def _advice(self, finding: dict, patch, detection: dict | None) -> tuple[str, str]:
        prompt = (
            "You are a secure-coding advisor. In 2 sentences, explain why this fix addresses the "
            f"vulnerability and one residual risk to watch. Vulnerability: {finding['title']} ({finding['cwe']}) "
            f"on {finding['endpoint']}. Fix applied: {patch.title}. "
            f"Detection: {detection['rule'] if detection else 'n/a'}."
        )
        text = self.lyzr.ask(prompt, session=f"advice-{finding['vuln_type']}") if self.lyzr.enabled else None
        if text:
            return text, "lyzr"
        return patch.rationale, "builtin"

    def _patch(self, case: dict, findings: list[dict], rnd: int, detections: list[dict]) -> list[dict]:
        records: list[dict] = []
        det_by_id = {d["finding_id"]: d for d in detections}
        target = case["target"]
        old_build = self._build(target)
        seen: set[str] = set()
        case_dir = self.work_dir / case["id"]
        case_dir.mkdir(parents=True, exist_ok=True)
        for f in findings:
            v = f["vuln_type"]
            if v in seen:
                continue
            seen.add(v)
            src = self.app_path.read_text()
            patch = next_patch(v, src)
            if patch is None:
                records.append({"finding_id": f["id"], "vuln_type": v, "applied": False,
                                "title": "No further automated fix available - escalate to a human engineer",
                                "level": current_level(v, src), "diff": "", "advice": "", "advice_source": "builtin"})
                events.emit("status", "blue", f"{f['id']}: no further automated patch for {v}; escalating")
                continue
            events.emit("status", "blue", f"Round {rnd}: applying '{patch.title}' for {f['id']} ({v})")
            after = apply_patch(src, patch)
            diff = make_diff(src, after)
            self.app_path.write_text(after)
            (case_dir / f"patch-r{rnd}-{v}.diff").write_text(diff)
            advice, source = self._advice(f, patch, det_by_id.get(f["id"]))
            rec = {"finding_id": f["id"], "vuln_type": v, "applied": True, "title": patch.title,
                   "level": patch.level, "diff": diff, "advice": advice, "advice_source": source}
            records.append(rec)
            events.emit("patch", "blue", f"{patch.title} ({v}, round {rnd})",
                        {"diff": diff, "finding_id": f["id"], "advice": advice, "advice_source": source})
        if any(r["applied"] for r in records):
            events.emit("status", "blue", "Waiting for the target app to hot-reload the patched code...")
            new_build = self._wait_reload(target, old_build)
            events.emit("status", "blue", f"Target reloaded (build {new_build})" if new_build
                        else "Target did not report a new build in time; retest will tell")
        return records

    # ------------------------------------------------------------ handlers
    async def handle(self, env: Envelope) -> list[Out]:
        if env.type == "findings":
            return await asyncio.to_thread(self._on_findings, env)
        if env.type == "challenge":
            return await asyncio.to_thread(self._on_challenge, env)
        return []

    def _on_findings(self, env: Envelope) -> list[Out]:
        findings = env.body["findings"]
        case = self.cases.setdefault(env.case_id, {
            "id": env.case_id, "target": env.body["target"],
            "since": env.body.get("scan_started", time.time() - 600) - 2, "findings": findings,
        })
        events.emit("status", "blue", f"Analysing audit log for {len(findings)} reported attacks")
        detections = detect(findings, read_log(self.log_path, case["since"]))
        for d in detections:
            events.emit("status", "blue", f"{d['finding_id']}: " + (
                f"DETECTED by {d['rule']} ({d['hits']} log hits)" if d["detected"]
                else f"MISSED - no rule fired ({d['rule']})"))
        patches = self._patch(case, findings, 1, detections)
        return [self._retest_request(env, case, findings, detections, patches, 1)]

    def _on_challenge(self, env: Envelope) -> list[Out]:
        case = self.cases[env.case_id]
        failed = [x["finding"] for x in env.body["failed"]]
        rnd = env.round
        events.emit("status", "blue", f"Challenged by Referee: {len(failed)} fix(es) bypassed. Re-analysing.")
        detections = detect(failed, read_log(self.log_path, case["since"]))
        for d in detections:
            events.emit("status", "blue", f"{d['finding_id']}: bypass attempt " + (
                f"also caught by {d['rule']}" if d["detected"] else "was NOT detected"))
        patches = self._patch(case, failed, rnd, detections)
        return [self._retest_request(env, case, failed, detections, patches, rnd)]

    def _retest_request(self, env, case, findings, detections, patches, rnd) -> Out:
        body = {
            "target": case["target"], "findings": findings, "detections": detections,
            "patches": [{k: v for k, v in p.items() if k != "diff"} | {"diff_lines": p["diff"].count("\n")}
                        for p in patches],
        }
        out_env = Envelope(type="retest_request", case_id=env.case_id, frm="blue", to="red", round=rnd,
                           body=evidence.redact(body), cc=["referee"], requested_by=env.requested_by)
        # The dashboard is local, so it gets the log samples and Red's full evidence for these findings.
        stored = {f["id"]: f for f in evidence.load(env.case_id, "findings", [], self.work_dir)}
        dash = {**body, "findings": [{**f, **stored.get(f["id"], {})} for f in findings]}
        det = sum(1 for d in detections if d["detected"])
        plines = [f"- {p['finding_id']}: **{p['title']}**" + ("" if p["applied"] else " (not applied)") for p in patches]
        if not findings:
            summary = ("Blue here. Red reported no exploitable issues, so there is nothing to patch. "
                       "Red, please confirm with a retest; Referee, FYI.")
        else:
            summary = (f"Blue here. Round {rnd}: detected {det}/{len(detections)} attacks in the audit log and "
                       f"patched the source (hot-reloaded). Red, please retest; Referee, FYI:\n" + "\n".join(plines))
        return Out(out_env, ["red", "referee"], summary, dashboard_body=dash)
