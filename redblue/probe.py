"""Hand-fired attacks for the dashboard's "Try it yourself" panel.

A person (a judge, say) picks a preset or types a payload, and this module sends it to the local
test app and explains in plain words what happened. It exists so the before/after of Blue's patches
can be *felt*, not just read: fire the XSS payload, run the simulation, fire it again.

Hard limits, all enforced here and unit-tested:
  * only the three known endpoints, never a caller-supplied path or URL;
  * only the loopback test app (same guard the Red agent uses);
  * short inputs, short timeouts, short responses.
"""
import html
import json
import urllib.error
import urllib.parse
import urllib.request

from . import guard

KINDS = ("search", "greet", "invoice")
MAX_VALUE = 200
TIMEOUT = 4
EXCERPT = 700


class BadProbe(ValueError):
    """The request is not one of the supported probes. The message is safe to show the user."""


def _get(url: str, headers: dict | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read(20000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(20000).decode("utf-8", "replace")


def _post_json(url: str, payload: dict) -> tuple[int, str]:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read(20000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(20000).decode("utf-8", "replace")


def _result(kind, shown, status, body, worked, headline, detail):
    return {"kind": kind, "request": shown, "status": status, "excerpt": body[:EXCERPT],
            "worked": worked, "headline": headline, "detail": detail}


def run(base: str, kind: str, value: str) -> dict:
    if kind not in KINDS:
        raise BadProbe("Unknown attack type.")
    if not isinstance(value, str) or len(value) > MAX_VALUE:
        raise BadProbe(f"Keep the payload under {MAX_VALUE} characters.")
    base = guard.assert_local_target(base)
    if kind == "search":
        return _search(base, value)
    if kind == "greet":
        return _greet(base, value)
    return _invoice(base, value)


def _search(base: str, value: str) -> dict:
    shown = "GET /search?q=" + value
    status, body = _get(f"{base}/search?q={urllib.parse.quote(value)}")
    if status >= 500 and "database error" in body:
        return _result("search", shown, status, body, True, "Attack worked",
                       "Your text went straight into the SQL query and the database complained. "
                       "That error message is already a leak.")
    try:
        data = json.loads(body)
    except ValueError:
        data = {}
    names = [r.get("name", "") for r in data.get("results", [])]
    if any(n.startswith("INTERNAL") for n in names):
        return _result("search", shown, status, body, True, "Attack worked",
                       f"The search returned {data.get('count')} rows, including hidden internal records "
                       "that the page is supposed to keep private.")
    if data.get("count"):
        return _result("search", shown, status, body, None, "Normal search",
                       f"{data['count']} visible product(s) matched. Nothing hidden came back.")
    return _result("search", shown, status, body, False, "Blocked",
                   "The app treated your text as a plain search word. No rows, no hidden data, no error.")


def _greet(base: str, value: str) -> dict:
    shown = "GET /greet?name=" + value
    status, body = _get(f"{base}/greet?name={urllib.parse.quote(value)}")
    risky = "<" in value or ">" in value
    if value and value in body and risky:
        return _result("greet", shown, status, body, True, "Attack worked",
                       "The page printed your input back as live HTML. A browser would run it. "
                       "That is reflected cross-site scripting.")
    if value and (html.escape(value, quote=True) in body or html.escape(value, quote=False) in body):
        return _result("greet", shown, status, body, False, "Blocked",
                       "The app turned your input into harmless text (&lt; and &gt;). A browser shows it, it never runs it.")
    if value and value not in body and risky:
        return _result("greet", shown, status, body, None, "Partly filtered",
                       "The app removed some of your input instead of encoding it. Try a different payload, "
                       "for example one that uses an event handler.")
    return _result("greet", shown, status, body, False, "Normal greeting", "Nothing dangerous was sent.")


def _invoice(base: str, value: str) -> dict:
    try:
        n = int(value)
    except ValueError:
        raise BadProbe("Invoice must be a number between 1 and 99.") from None
    if not 1 <= n <= 99:
        raise BadProbe("Invoice must be a number between 1 and 99.")
    shown = f"GET /api/invoices/{n}  (logged in as alice)"
    s, b = _post_json(f"{base}/login", {"username": "alice", "password": "wonderland"})
    try:
        token = json.loads(b)["token"]
    except (ValueError, KeyError):
        raise BadProbe("Could not log in to the test app as alice.") from None
    status, body = _get(f"{base}/api/invoices/{n}", {"X-Token": token})
    try:
        owner = json.loads(body).get("owner")
    except ValueError:
        owner = None
    if status == 200 and owner and owner != "alice":
        return _result("invoice", shown, status, body, True, "Attack worked",
                       f"Alice just read an invoice that belongs to {owner}. The app never checked who owns it.")
    if status == 200:
        return _result("invoice", shown, status, body, None, "Normal request",
                       "That invoice is Alice's own. Try 3 or 4, which belong to Bob.")
    if status in (401, 403, 404):
        return _result("invoice", shown, status, body, False, "Blocked",
                       "The app refused. Alice is not allowed to see someone else's invoice.")
    return _result("invoice", shown, status, body, None, f"Unexpected answer ({status})", "See the raw response below.")
