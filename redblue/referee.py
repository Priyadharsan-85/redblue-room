"""Referee agent: refuses to certify a fix until Red can no longer break it.

It listens (CC) to Blue's patch reports, judges Red's retest results, challenges
Blue when a fix is bypassed, and only then issues the final verified report.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import config, evidence, events
from .base import AgentCore
from .lyzr_client import LyzrClient
from .protocol import Envelope, Out


class RefereeAgent(AgentCore):
    role = "referee"

    def __init__(self, report_dir: Path | None = None, lyzr: LyzrClient | None = None,
                 work_dir: Path | None = None):
        self.report_dir = Path(report_dir or config.REPORT_DIR)
        self.work_dir = work_dir
        self.lyzr = lyzr or LyzrClient()
        self.cases: dict[str, dict] = {}

    def _case(self, env: Envelope) -> dict:
        return self.cases.setdefault(env.case_id, {
            "findings": {}, "detections": {}, "patches": [], "rounds": [], "fixed_round": {},
            "target": env.body.get("target"), "started": time.time(), "requested_by": env.requested_by,
        })

    async def observe(self, env: Envelope) -> None:
        """CC'd on Blue's retest requests: record findings, detections and patches."""
        if env.type != "retest_request":
            return
        c = self._case(env)
        for f in env.body.get("findings", []):
            c["findings"][f["id"]] = f
        for d in env.body.get("detections", []):
            c["detections"][d["finding_id"]] = d
        for p in env.body.get("patches", []):
            c["patches"].append({**p, "round": env.round})
        events.emit("status", "referee", f"Round {env.round}: noted Blue's report "
                    f"({len(env.body.get('patches', []))} patches, "
                    f"{sum(1 for d in env.body.get('detections', []) if d['detected'])} detections)")

    async def handle(self, env: Envelope) -> list[Out]:
        if env.type != "retest_result":
            return []
        c = self._case(env)
        results = env.body["results"]
        rnd = env.round
        still = [r for r in results if r["exploited"]]
        for r in results:
            if not r["exploited"] and r["finding_id"] not in c["fixed_round"]:
                c["fixed_round"][r["finding_id"]] = rnd
        c["rounds"].append({"round": rnd, "retested": len(results), "still_exploitable": [r["finding_id"] for r in still]})
        events.emit("status", "referee", f"Round {rnd}: {len(results) - len(still)}/{len(results)} fixes hold up")

        if still and rnd < config.MAX_ROUNDS:
            # Red's room message only says *that* a fix was bypassed; the payload is in the local store.
            local = {r["finding_id"]: r for r in evidence.load(env.case_id, f"retest-r{rnd}", [], self.work_dir)}
            failed = [{"finding": c["findings"][r["finding_id"]],
                       "bypass_payload": local.get(r["finding_id"], {}).get("payload"),
                       "evidence": local.get(r["finding_id"], {}).get("evidence")} for r in still]
            body = {"target": c["target"], "failed": failed}
            ch = Envelope(type="challenge", case_id=env.case_id, frm="referee", to="blue", round=rnd + 1,
                          body=evidence.redact(body), requested_by=env.requested_by)
            lines = [f"- **{x['finding']['id']}** ({x['finding']['vuln_type']}) was bypassed "
                     "(payload in the local evidence store)" for x in failed]
            summary = (f"Referee here. **Challenge:** not every fix holds up. Blue, round {rnd + 1} is on you:\n"
                       + "\n".join(lines))
            events.emit("status", "referee", f"Challenging Blue on {len(failed)} bypassed fix" + ("" if len(failed) == 1 else "es"))
            return [Out(ch, ["blue"], summary, dashboard_body=body)]
        return [self._final(env, c, rnd)]

    # ------------------------------------------------------------------ final
    def _final(self, env: Envelope, c: dict, rnd: int) -> Out:
        findings = list(c["findings"].values())
        rows = []
        for f in findings:
            fixed = f["id"] in c["fixed_round"]
            d = c["detections"].get(f["id"], {})
            rows.append({
                "id": f["id"], "type": f["vuln_type"], "title": f["title"], "severity": f["severity"],
                "cwe": f["cwe"], "endpoint": f["endpoint"], "detected": bool(d.get("detected")),
                "rule": d.get("rule"), "fixed": fixed, "fixed_in_round": c["fixed_round"].get(f["id"]),
            })
        verified = all(r["fixed"] for r in rows) and bool(rows)
        n_fixed = sum(r["fixed"] for r in rows)
        n_det = sum(r["detected"] for r in rows)
        bypassed = [r for r in rows if r["fixed"] and (r["fixed_in_round"] or 1) > 1]
        if not rows:
            # Nothing was exploitable, so nothing was fixed or left open. Saying "unresolved" here would be false.
            verdict = "NO_FINDINGS"
            story = (f"Red found no exploitable issues at {c['target']}, so there was nothing to fix. "
                     "If you expected findings, the target may already be patched: run "
                     "`python scripts/reset.py` and scan again.")
        else:
            verdict = "VERIFIED" if verified else "UNRESOLVED"
            story = (f"{len(rows)} vulnerabilities found, {n_det} detected by Blue's rules, {n_fixed} fixed and "
                     f"re-attacked by Red across {rnd} round(s).")
            if bypassed:
                story += (" First-attempt fixes for " + ", ".join(r["id"] for r in bypassed) +
                          " were bypassed by Red; the Referee's challenge forced a stronger patch.")
            if not verified:
                story += " Some issues remain exploitable and need human review."
        exec_summary, source = story, "builtin"
        if self.lyzr.enabled and rows:
            text = self.lyzr.ask("Write a 3-sentence executive summary of this security exercise for a CISO: "
                                 + json.dumps({"verdict": verdict, "rows": rows, "rounds": rnd}),
                                 session=f"summary-{env.case_id}")
            if text:
                exec_summary, source = text, "lyzr"

        report = {"case_id": env.case_id, "verdict": verdict, "target": c["target"], "rounds": rnd,
                  "findings": rows, "round_log": c["rounds"], "patches": c["patches"],
                  "summary": exec_summary, "summary_source": source,
                  "requested_by": c["requested_by"], "duration_s": round(time.time() - c["started"], 1)}
        self._write(report)
        events.emit("verdict", "referee", f"{verdict}: {n_fixed}/{len(rows)} fixed, {n_det}/{len(rows)} detected",
                    {"report": report})

        table = "\n".join(
            f"- {'OK' if r['fixed'] else 'OPEN'} **{r['id']}** {r['title']} [{r['severity']}] - "
            f"detected: {'yes (' + str(r['rule']) + ')' if r['detected'] else 'NO'}; "
            f"fixed in round {r['fixed_in_round'] or '-'}" for r in rows)
        summary = (f"Referee here. **Verdict: {verdict}** after {rnd} round(s).\n{exec_summary}\n\n{table}\n\n"
                   f"Full report: `reports/{env.case_id}.md`")
        out_env = Envelope(type="final_report", case_id=env.case_id, frm="referee", to="human", round=rnd,
                           body={"verdict": verdict, "findings": rows, "summary": exec_summary},
                           requested_by=env.requested_by)
        return Out(out_env, [], summary, extra_mention_names=[c["requested_by"]])

    def _write(self, rep: dict) -> None:
        self.report_dir.mkdir(parents=True, exist_ok=True)
        (self.report_dir / f"{rep['case_id']}.json").write_text(json.dumps(rep, indent=2))
        md = [f"# Red/Blue exercise report - {rep['case_id']}", "",
              f"**Verdict:** {rep['verdict']}  |  **Target:** `{rep['target']}`  |  "
              f"**Rounds:** {rep['rounds']}  |  **Duration:** {rep['duration_s']}s", "",
              "## Summary", rep["summary"], "", "## Findings", "",
              "| ID | Type | Severity | Endpoint | Detected | Fixed (round) |", "|---|---|---|---|---|---|"]
        for r in rep["findings"]:
            md.append(f"| {r['id']} | {r['title']} ({r['cwe']}) | {r['severity']} | `{r['endpoint']}` | "
                      f"{'yes ' + str(r['rule']) if r['detected'] else 'no'} | "
                      f"{'yes (r' + str(r['fixed_in_round']) + ')' if r['fixed'] else 'NO'} |")
        md += ["", "## Round log", ""]
        for r in rep["round_log"]:
            md.append(f"- Round {r['round']}: retested {r['retested']}, still exploitable: "
                      f"{', '.join(r['still_exploitable']) or 'none'}")
        md += ["", "## Patches applied by Blue", ""]
        for p in rep["patches"]:
            by = " (written by Claude)" if p.get("source") == "llm" else ""
            md.append(f"- Round {p['round']} - {p['finding_id']} ({p['vuln_type']}): **{p['title']}**{by}"
                      f"{'' if p.get('applied', True) else ' (not applied)'} - {p.get('advice', '')} "
                      f"_(source: {p.get('advice_source', 'builtin')})_")
        (self.report_dir / f"{rep['case_id']}.md").write_text("\n".join(md) + "\n")
