"""Blue's remediation library: a ladder of code patches per vulnerability class.

Each patch is an exact text replacement on the target app's source, so the diff
the dashboard shows is the diff that really went into the file.

The ladder is intentionally realistic rather than perfect: for XSS the first
rung is the classic quick-fix most teams reach for (strip <script>), which a
motivated attacker walks straight around with an event-handler payload. The
Referee catches that, challenges Blue, and Blue climbs to the correct fix
(output encoding). That back-and-forth is the agent-to-agent collaboration the
demo is built to show.
"""
from __future__ import annotations

import difflib
from dataclasses import dataclass


@dataclass(frozen=True)
class Patch:
    vuln: str
    level: int
    title: str
    old: str
    new: str
    rationale: str


# --- exact snippets from target_app/app.py -----------------------------------
SQLI_OLD = (
    "    sql = f\"SELECT id, name, price FROM products WHERE name LIKE '%{q}%' AND visible = 1\"\n"
    "    try:\n"
    "        rows = db().execute(sql).fetchall()\n"
)
SQLI_NEW = (
    "    sql = \"SELECT id, name, price FROM products WHERE name LIKE ? AND visible = 1\"\n"
    "    try:\n"
    "        rows = db().execute(sql, (f\"%{q}%\",)).fetchall()  # blue-patch r1: parameterised query\n"
)

XSS_ORIG = '    name = request.args.get("name", "friend")\n'
XSS_V1_LINE = '    name = re.sub(r"(?i)<\\s*script", "", name)  # blue-patch r1: strip <script> tags\n'
XSS_V2_LINE = "    name = html.escape(name, quote=True)  # blue-patch r2: contextual output encoding\n"

IDOR_OLD = (
    '    g.resource_owner = inv["owner"]\n'
    "    return jsonify(dict(inv))\n"
)
IDOR_NEW = (
    '    g.resource_owner = inv["owner"]\n'
    '    if inv["owner"] != user:  # blue-patch r1: object-level authorisation check\n'
    '        return jsonify({"error": "forbidden"}), 403\n'
    "    return jsonify(dict(inv))\n"
)

PATCHES: dict[str, list[Patch]] = {
    "sqli": [
        Patch(
            "sqli", 1, "Parameterised query", SQLI_OLD, SQLI_NEW,
            "User input is bound as a parameter, never concatenated into SQL.",
        ),
    ],
    "xss": [
        Patch(
            "xss", 1, "Strip <script> tags", XSS_ORIG, XSS_ORIG + XSS_V1_LINE,
            "Quick mitigation: remove <script> openers from reflected input.",
        ),
        Patch(
            "xss", 2, "Contextual output encoding", XSS_V1_LINE, XSS_V2_LINE,
            "Blacklists are bypassable (event handlers, SVG, ...). HTML-encode on output instead.",
        ),
    ],
    "idor": [
        Patch(
            "idor", 1, "Object-level authorisation", IDOR_OLD, IDOR_NEW,
            "Verify the authenticated user owns the requested object before returning it.",
        ),
    ],
}


def current_level(vuln: str, src: str) -> int:
    level = 0
    for p in PATCHES.get(vuln, []):
        if p.new in src and p.new != p.old:
            level = max(level, p.level)
    return level


def next_patch(vuln: str, src: str) -> Patch | None:
    level = current_level(vuln, src)
    for p in PATCHES.get(vuln, []):
        if p.level == level + 1:
            return p
    return None


def apply_patch(src: str, patch: Patch) -> str:
    if patch.old not in src:
        raise ValueError(f"patch {patch.vuln}/r{patch.level}: target snippet not found in source")
    return src.replace(patch.old, patch.new, 1)


def make_diff(before: str, after: str, name: str = "app.py") -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(True), after.splitlines(True), f"a/{name}", f"b/{name}", n=2
        )
    )
