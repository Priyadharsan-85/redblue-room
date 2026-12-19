"""Blue's LLM patch writer: Claude reads the vulnerable source and proposes a fix.

A proposal is never trusted on its own. Before Blue keeps it, it has to pass three gates:

  1. it must be an exact, unique text replacement in the current source (no guessing
     what the model meant), and the patched file must still compile;
  2. after the app hot-reloads, Blue's regression checks must still pass, so the fix
     cannot "work" by breaking the feature (see Blue's smoke test);
  3. Red retests the patched app and the Referee only certifies the fix if Red fails.

If any gate fails, or no credentials are configured, Blue falls back to its built-in
patch ladder (patches.py), so the demo and the tests run with zero keys.

Configuration (environment or .env):
    RB_PATCHER   auto (default: LLM when Anthropic credentials are set) | llm | ladder
    RB_LLM_MODEL claude-opus-5-5 (default)
    RB_LLM_EFFORT high (default)
Credentials: `ant auth login` (with RB_PATCHER=llm), or ANTHROPIC_API_KEY.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any

from . import config
from .patches import Patch

log = logging.getLogger("redblue.llm")

MAX_NEW_CHARS = 4000  # a fix for one endpoint should be small; anything bigger is rejected
FALLBACK_BETA = "server-side-fallback-2026-07-01"

SYSTEM = """You are the Blue agent in an authorised security exercise. You fix vulnerabilities in a small \
Python Flask app that is deliberately vulnerable and runs only on 127.0.0.1.

You receive the app's full source and one vulnerability that a red-team agent exploited. Propose the \
smallest correct fix, as one exact text replacement:
- "old" must be copied character for character from the source, including indentation and line breaks, \
and must appear exactly once. Include enough surrounding lines to make it unique.
- "new" replaces "old". Keep the endpoint working for legitimate input: same URL, same parameters, \
same response shape and status codes for normal requests.
- Fix the root cause (parameterised queries, contextual output encoding, an ownership check), not a \
blacklist of attack strings. If a previous fix was bypassed, the new fix must hold against that bypass \
and the whole class of similar inputs.
- Use only the standard library and modules the file already imports; add an import line inside "new" \
only if that import is part of the replaced region.
- Do not remove the audit log, routes, or other endpoints, and do not touch code unrelated to this \
vulnerability.
"title" is a short name for the fix (under 60 characters, plain words, no code or markup). "rationale" \
is one or two sentences on why it fixes the root cause."""

SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "rationale": {"type": "string"},
        "old": {"type": "string"},
        "new": {"type": "string"},
    },
    "required": ["title", "rationale", "old", "new"],
    "additionalProperties": False,
}


class PatchRejected(Exception):
    """The model's proposal failed a gate. The message says which, in plain words."""


def _have_credentials() -> bool:
    return any(os.getenv(k) for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"))


class LLMPatcher:
    def __init__(self, client: Any = None, model: str | None = None, effort: str | None = None,
                 mode: str | None = None):
        self._client = client
        self.model = model or config.LLM_MODEL
        self.effort = effort or config.LLM_EFFORT
        self.mode = (mode or config.PATCHER).lower()

    @property
    def enabled(self) -> bool:
        if self.mode == "ladder":
            return False
        if self._client is not None or self.mode == "llm":
            return True
        return self.mode == "auto" and _have_credentials()

    def _api(self):
        if self._client is None:
            import anthropic  # optional dependency; only needed when the LLM patcher is on
            self._client = anthropic.Anthropic()
        return self._client

    # ------------------------------------------------------------------ prompt
    @staticmethod
    def _prompt(src: str, finding: dict, detection: dict | None, bypass: dict | None) -> str:
        parts = [
            "<source file=\"app.py\">", src, "</source>", "",
            "<vulnerability>",
            f"type: {finding['vuln_type']}",
            f"title: {finding['title']} ({finding.get('cwe', '')})",
            f"endpoint: {finding['endpoint']}  parameter: {finding.get('param', '')}",
        ]
        if finding.get("evidence"):
            parts.append(f"red-team evidence: {finding['evidence']}")
        if detection and detection.get("rule"):
            parts.append(f"detected by rule {detection['rule']}: {detection.get('rule_description', '')}")
        parts.append("</vulnerability>")
        if bypass:
            parts += ["", "<previous_fix_bypassed>",
                      "A fix is already in the source above, and the red-team agent got around it.",
                      f"bypass input: {bypass.get('payload')}",
                      f"evidence: {bypass.get('evidence')}",
                      "</previous_fix_bypassed>"]
        parts += ["", "Return the replacement as JSON matching the schema."]
        return "\n".join(parts)

    # ------------------------------------------------------------------ propose
    def propose(self, src: str, finding: dict, detection: dict | None = None,
                bypass: dict | None = None, level: int = 1) -> Patch:
        """Ask the model for a fix and check gate 1. Raises PatchRejected (or an API error)."""
        resp = self._api().beta.messages.create(
            model=self.model,
            max_tokens=16000,
            betas=[FALLBACK_BETA],
            fallbacks="default",
            system=SYSTEM,
            output_config={"effort": self.effort, "format": {"type": "json_schema", "schema": SCHEMA}},
            messages=[{"role": "user", "content": self._prompt(src, finding, detection, bypass)}],
        )
        if getattr(resp, "stop_reason", None) == "refusal":
            raise PatchRejected("the model declined to write this fix")
        if getattr(resp, "stop_reason", None) == "max_tokens":
            raise PatchRejected("the model's answer was cut off")
        text = next((b.text for b in resp.content if getattr(b, "type", None) == "text"), None)
        try:
            data = json.loads(text or "")
            old, new = data["old"], data["new"]
            title = " ".join(str(data["title"]).split())[:80] or "LLM-written fix"
            rationale = " ".join(str(data["rationale"]).split())
        except (ValueError, KeyError, TypeError):
            raise PatchRejected("the model's answer was not the expected JSON") from None
        validate(src, old, new)
        return Patch(finding["vuln_type"], level, title, old, new, rationale)


def validate(src: str, old: str, new: str) -> str:
    """Gate 1: an exact, unique replacement that leaves valid Python. Returns the patched source."""
    if not old.strip():
        raise PatchRejected("the proposed patch replaces nothing")
    count = src.count(old)
    if count == 0:
        raise PatchRejected("the text to replace is not in the source (the model misquoted it)")
    if count > 1:
        raise PatchRejected("the text to replace appears more than once, so the edit is ambiguous")
    if old == new:
        raise PatchRejected("the proposed patch changes nothing")
    if len(new) > MAX_NEW_CHARS:
        raise PatchRejected(f"the proposed patch is too large ({len(new)} characters)")
    after = src.replace(old, new, 1)
    try:
        compile(after, "app.py", "exec")
    except SyntaxError as exc:
        raise PatchRejected(f"the patched file would not run (syntax error on line {exc.lineno})") from None
    return after
