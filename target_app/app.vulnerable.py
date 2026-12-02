"""Acme Billing & Catalog -- a DELIBERATELY VULNERABLE demo target.

Bound to 127.0.0.1 only. It exists so the Red agent has something safe to attack
and the Blue agent has something to defend and patch. Never deploy this.

Seeded weaknesses (all textbook, all local):
  * /search          SQL injection        (CWE-89)
  * /greet           reflected XSS        (CWE-79)
  * /api/invoices/N  broken object-level authorization / IDOR (CWE-639)

Every request is written to an audit log (JSON lines) that the Blue agent reads.
"""
import hashlib
import html
import json
import os
import re
import sqlite3
import time
from pathlib import Path

from flask import Flask, g, jsonify, request

app = Flask(__name__)
SRC = Path(__file__).resolve()
BUILD = hashlib.sha256(SRC.read_bytes()).hexdigest()[:12]
LOG_PATH = Path(os.getenv("TARGET_LOG", SRC.parent / "logs" / "access.jsonl"))

USERS = {"alice": "wonderland", "bob": "builder"}
TOKENS = {f"tok-{u}": u for u in USERS}

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.row_factory = sqlite3.Row
_db.executescript(
    """
    CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL, visible INTEGER);
    INSERT INTO products VALUES
      (1, 'widget', 9.99, 1), (2, 'gadget', 19.50, 1), (3, 'gizmo', 4.25, 1),
      (4, 'doohickey', 7.00, 1),
      (5, 'INTERNAL-prototype-x', 9999.0, 0), (6, 'INTERNAL-supplier-costs', 0.0, 0);
    CREATE TABLE invoices (id INTEGER PRIMARY KEY, owner TEXT, item TEXT, amount REAL);
    INSERT INTO invoices VALUES
      (1, 'alice', 'Laptop', 1200.0), (2, 'alice', 'Mouse', 25.0),
      (3, 'bob', 'Server rack', 5400.0), (4, 'bob', 'Support licence', 300.0),
      (5, 'alice', 'USB cable', 12.0), (6, 'bob', 'Docking station', 150.0);
    """
)


def db():
    return _db


def current_user():
    return TOKENS.get(request.headers.get("X-Token", ""))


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
        with LOG_PATH.open("a") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:  # logging must never break the app
        pass
    return resp


@app.get("/")
def index():
    return """<!doctype html><html><head><title>Acme</title></head><body>
<h1>Acme Billing &amp; Catalog</h1>
<p><em>Deliberately vulnerable demo target - localhost only.</em></p>
<p data-demo-credentials>Demo account: alice / wonderland</p>
<form action="/search" method="get">Search catalog: <input name="q"><button>Go</button></form>
<form action="/greet" method="get">Your name: <input name="name"><button>Greet me</button></form>
<form action="/login" method="post">User <input name="username"> Pass <input name="password" type="password"><button>Login</button></form>
<p><a href="/api/invoices/1">My latest invoice</a></p>
</body></html>"""


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok", "build": BUILD})


@app.get("/search")
def search():
    q = request.args.get("q", "")
    sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%' AND visible = 1"
    try:
        rows = db().execute(sql).fetchall()
    except sqlite3.Error as exc:
        g.sql_error = str(exc)
        return jsonify({"error": f"database error: {exc}"}), 500
    return jsonify({"count": len(rows), "results": [dict(r) for r in rows]})


@app.get("/greet")
def greet():
    name = request.args.get("name", "friend")
    return f"<html><body><h1>Hello, {name}!</h1></body></html>"


@app.post("/login")
def login():
    data = request.get_json(silent=True) or request.form
    user, pw = data.get("username", ""), data.get("password", "")
    if pw and USERS.get(user) == pw:
        return jsonify({"user": user, "token": f"tok-{user}"})
    return jsonify({"error": "invalid credentials"}), 401


@app.get("/api/invoices/<int:inv_id>")
def invoice(inv_id):
    user = current_user()
    if not user:
        return jsonify({"error": "authentication required"}), 401
    inv = db().execute(
        "SELECT id, owner, item, amount FROM invoices WHERE id = ?", (inv_id,)
    ).fetchone()
    if inv is None:
        return jsonify({"error": "not found"}), 404
    g.resource_owner = inv["owner"]
    return jsonify(dict(inv))


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.getenv("TARGET_PORT", "5050")),
        debug=False,
        use_reloader=os.getenv("TARGET_RELOAD", "1") == "1",
    )
