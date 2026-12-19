"""Team Notes -- a second DELIBERATELY VULNERABLE demo target, built differently from Acme.

Bound to 127.0.0.1 only. It exists to show that the Red agent is not hard-wired to one app:
different routes, parameter names, login style (form POST returning an access token), auth
header (Authorization: Bearer), and response formats (HTML results, JSON API). Never deploy this.

Seeded weaknesses (all textbook, all local):
  * /notes/search?term=   SQL injection, results rendered as HTML        (CWE-89)
  * /hello?who=           reflected XSS                                  (CWE-79)
  * /api/v2/notes/<id>    broken object-level authorization / IDOR       (CWE-639)

It follows the same "instrumented target" contract as Acme: /healthz reports a build hash
of this file, and every request is appended to a JSON-lines audit log that Blue reads.
"""
import hashlib
import html
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path

from flask import Flask, g, jsonify, request

app = Flask(__name__)
SRC = Path(__file__).resolve()
BUILD = hashlib.sha256(SRC.read_bytes()).hexdigest()[:12]
LOG_PATH = Path(os.getenv("TARGET_LOG", SRC.parent / "logs" / "access.jsonl"))

ACCOUNTS = {"carol": "harbor-lights", "dave": "granite-path"}
SESSIONS: dict[str, str] = {}

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.row_factory = sqlite3.Row
_db.executescript(
    """
    CREATE TABLE notes (id INTEGER PRIMARY KEY, author TEXT, title TEXT, body TEXT, private INTEGER);
    INSERT INTO notes VALUES
      (1, 'carol', 'Standup agenda', 'Demo the new search page.', 0),
      (2, 'carol', 'Release checklist', 'Tag, build, announce.', 0),
      (3, 'dave', 'PRIVATE-salary-review', 'Raise bands for Q3.', 1),
      (4, 'dave', 'Vendor shortlist', 'Three quotes received.', 0),
      (5, 'dave', 'PRIVATE-incident-notes', 'Root cause still open.', 1),
      (6, 'carol', 'Team lunch', 'Friday at noon.', 0);
    """
)


def db():
    return _db


def current_user():
    auth = request.headers.get("Authorization", "")
    return SESSIONS.get(auth[7:]) if auth.startswith("Bearer ") else None


@app.after_request
def audit(resp):
    """Append one JSON line per request. Blue's detection engine reads this."""
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts": time.time(),
            "method": request.method,
            "path": request.path,
            "query": request.query_string.decode("utf-8", "replace"),
            "user": current_user(),
            "status": resp.status_code,
            "resp_len": resp.calculate_content_length() or 0,
            "sql_error": getattr(g, "sql_error", None),
            "resource_owner": getattr(g, "resource_owner", None),
        }
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:  # logging must never break the app
        pass
    return resp


@app.get("/")
def index():
    return """<!doctype html><html><head><title>Team Notes</title></head><body>
<h1>Team Notes</h1>
<p><em>Deliberately vulnerable demo target - localhost only.</em></p>
<form action="/notes/search" method="get"><input name="term" placeholder="Search notes"><button>Search</button></form>
<form action="/hello" method="get"><input name="who" placeholder="Your name"><button>Say hello</button></form>
<form action="/auth/login" method="post"><input name="username"><input name="password" type="password"><button>Sign in</button></form>
<nav><a href="/notes/search?term=agenda">Agenda notes</a> | <a href="/api/v2/notes/2">Example note (API)</a></nav>
</body></html>"""


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok", "build": BUILD})


@app.get("/notes/search")
def notes_search():
    term = request.args.get("term", "")
    sql = f"SELECT id, title FROM notes WHERE private = 0 AND title LIKE '%{term}%'"
    try:
        rows = db().execute(sql).fetchall()
    except sqlite3.Error as exc:
        g.sql_error = str(exc)
        return f"<html><body><p>Search failed: {html.escape(str(exc))}</p></body></html>", 500
    items = "".join(f"<li>{html.escape(r['title'])}</li>" for r in rows)
    return f"<html><body><h2>Results</h2><ul class=\"results\">{items}</ul></body></html>"


@app.get("/hello")
def hello():
    who = request.args.get("who", "there")
    return f"<html><body><p>Hi {who}, welcome back.</p></body></html>"


@app.post("/auth/login")
def auth_login():
    user, pw = request.form.get("username", ""), request.form.get("password", "")
    if pw and ACCOUNTS.get(user) == pw:
        token = secrets.token_hex(12)
        SESSIONS[token] = user
        return jsonify({"access_token": token, "token_type": "bearer"})
    return jsonify({"error": "invalid credentials"}), 401


@app.get("/api/v2/notes/<int:note_id>")
def api_note(note_id):
    user = current_user()
    if not user:
        return jsonify({"error": "missing or invalid bearer token"}), 401
    note = db().execute("SELECT id, author, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None:
        return jsonify({"error": "no such note"}), 404
    g.resource_owner = note["author"]
    return jsonify(dict(note))


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.getenv("TARGET_PORT", "5051")),
        debug=False,
        use_reloader=os.getenv("TARGET_RELOAD", "1") == "1",
    )
