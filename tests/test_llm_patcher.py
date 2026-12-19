"""Blue's LLM patch writer, driven by a fake Claude client (no network, no keys).

Covers the happy path (Claude's fixes are applied, retested and verified in one round) and
each gate that makes Blue fall back to its built-in ladder: a misquoted edit, a fix that
breaks normal use, and a refusal.
"""
import asyncio
import json
from types import SimpleNamespace

import pytest

from redblue.llm_patcher import LLMPatcher, PatchRejected, validate
from redblue.local_runtime import LocalRuntime
from redblue.patches import IDOR_NEW, IDOR_OLD, SQLI_NEW, SQLI_OLD, XSS_ORIG, XSS_V2_LINE

GOOD = {
    "sqli": {"title": "Bind the search term as a parameter", "rationale": "Input never becomes SQL.",
             "old": SQLI_OLD, "new": SQLI_NEW},
    "xss": {"title": "HTML-encode the name", "rationale": "Encoding on output defeats every tag and handler.",
            "old": XSS_ORIG, "new": XSS_ORIG + XSS_V2_LINE},
    "idor": {"title": "Check invoice ownership", "rationale": "Only the owner may read an invoice.",
             "old": IDOR_OLD, "new": IDOR_NEW},
}
# "Fixes" SQL injection by never returning anything: secure, and useless.
BREAKS_SEARCH = {**GOOD["sqli"], "title": "Return no rows",
                 "new": SQLI_OLD.replace("rows = db().execute(sql).fetchall()", "rows = []")}


class FakeClaude:
    """Answers like the Messages API with structured output; `answers` maps vuln type -> JSON or 'refuse'."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.calls.append(kw)
        prompt = kw["messages"][0]["content"]
        vuln = next(v for v in ("sqli", "xss", "idor") if f"type: {v}" in prompt)
        ans = self.answers.get(vuln, "refuse")
        if ans == "refuse":
            return SimpleNamespace(stop_reason="refusal", content=[])
        return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=json.dumps(ans))])


def _run(target, client, sub):
    patcher = LLMPatcher(client=client, mode="llm")
    rt = LocalRuntime(target["url"], quiet=True, timeout=200, app_path=target["app"], log_path=target["log"],
                      work_dir=target["dir"] / f"a-{sub}", report_dir=target["dir"] / f"r-{sub}", patcher=patcher)
    final = asyncio.run(rt.run())
    report = json.loads(next((target["dir"] / f"r-{sub}").glob("case-*.json")).read_text())
    return final, report


def test_claude_fixes_are_applied_and_verified_in_one_round(target):
    client = FakeClaude(GOOD)
    final, report = _run(target, client, "good")
    assert final.body["verdict"] == "VERIFIED" and report["rounds"] == 1
    assert {p["source"] for p in report["patches"]} == {"llm"}
    assert "html.escape(name" in target["app"].read_text()
    # the request is the documented shape: structured output, effort, server-side fallback
    kw = client.calls[0]
    assert kw["model"] == "claude-opus-5-5" and kw["fallbacks"] == "default"
    assert kw["output_config"]["format"]["type"] == "json_schema" and kw["output_config"]["effort"] == "high"
    # Blue gave Claude Red's local evidence (it is not in the room message)
    assert "red-team evidence:" in kw["messages"][0]["content"]


def test_misquoted_or_refused_fix_falls_back_to_the_ladder(target):
    answers = {**GOOD, "sqli": {**GOOD["sqli"], "old": "this text is not in the file"}, "idor": "refuse"}
    final, report = _run(target, FakeClaude(answers), "fallback")
    assert final.body["verdict"] == "VERIFIED"
    src = {p["vuln_type"]: p["source"] for p in report["patches"] if p["round"] == 1}
    assert src == {"sqli": "ladder", "xss": "llm", "idor": "ladder"}


def test_fix_that_breaks_normal_use_is_reverted(target):
    final, report = _run(target, FakeClaude({**GOOD, "sqli": BREAKS_SEARCH}), "regress")
    assert final.body["verdict"] == "VERIFIED"
    reverted = [p for p in report["patches"] if p.get("reverted")]
    assert reverted and all(p["source"] == "llm" for p in reverted)
    assert {p["vuln_type"] for p in report["patches"] if p["round"] == 1 and p["applied"]} == {"sqli", "xss", "idor"}
    assert "rows = []" not in target["app"].read_text()


def test_validate_gates():
    src = "a = 1\nb = 2\nb = 2\n"
    with pytest.raises(PatchRejected, match="not in the source"):
        validate(src, "c = 3", "c = 4")
    with pytest.raises(PatchRejected, match="more than once"):
        validate(src, "b = 2", "b = 3")
    with pytest.raises(PatchRejected, match="would not run"):
        validate(src, "a = 1", "a = (")
    assert validate(src, "a = 1", "a = 5").startswith("a = 5")


def test_patcher_is_off_without_credentials(monkeypatch):
    for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    assert not LLMPatcher(mode="auto").enabled
    assert not LLMPatcher(mode="ladder", client=object()).enabled
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    assert LLMPatcher(mode="auto").enabled
