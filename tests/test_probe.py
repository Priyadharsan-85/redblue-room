"""The hand-fired attack panel: it must work on the vulnerable app, see the patches, and refuse abuse."""
import shutil
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redblue import guard, probe  # noqa: E402


def test_unknown_kind_and_long_payload_refused():
    with pytest.raises(probe.BadProbe):
        probe.run("http://127.0.0.1:5050", "../admin", "x")
    with pytest.raises(probe.BadProbe):
        probe.run("http://127.0.0.1:5050", "greet", "a" * (probe.MAX_VALUE + 1))
    with pytest.raises(probe.BadProbe):
        probe.run("http://127.0.0.1:5050", "invoice", "not-a-number")
    with pytest.raises(probe.BadProbe):
        probe.run("http://127.0.0.1:5050", "invoice", "100")


def test_probe_never_leaves_loopback():
    with pytest.raises(guard.TargetNotAllowed):
        probe.run("http://example.com", "greet", "hi")


def test_probes_hit_the_vulnerable_app(target):
    base = target["url"]
    assert probe.run(base, "greet", "<img src=x onerror=alert(1)>")["worked"] is True
    assert probe.run(base, "search", "zzz' OR visible=0 --")["worked"] is True
    assert probe.run(base, "search", "'")["worked"] is True
    assert probe.run(base, "invoice", "3")["worked"] is True
    assert probe.run(base, "invoice", "1")["worked"] is None
    assert probe.run(base, "search", "nomatch")["worked"] is False


def test_probes_see_patched_code(target):
    """After the app source is hardened, the same hand-fired attacks report 'blocked'."""
    app = target["app"]
    src = app.read_text()
    src = src.replace('return f"<html><body><h1>Hello, {name}!</h1></body></html>"',
                      'return f"<html><body><h1>Hello, {html.escape(name, quote=True)}!</h1></body></html>"')
    src = src.replace("""    inv = db().execute(
        "SELECT id, owner, item, amount FROM invoices WHERE id = ?", (inv_id,)
    ).fetchone()""", """    inv = db().execute(
        "SELECT id, owner, item, amount FROM invoices WHERE id = ? AND owner = ?", (inv_id, user)
    ).fetchone()""")
    app.write_text(src)
    old = urllib.request.urlopen(target["url"] + "/healthz").read()
    for _ in range(60):
        time.sleep(0.25)
        if urllib.request.urlopen(target["url"] + "/healthz").read() != old:
            break
    base = target["url"]
    assert probe.run(base, "greet", "<img src=x onerror=alert(1)>")["worked"] is False
    assert probe.run(base, "invoice", "3")["worked"] is False


def _client():
    sys.path.insert(0, str(ROOT / "dashboard"))
    import server  # noqa: E402
    return server, server.app.test_client()


def test_dashboard_refuses_cross_site_posts_and_bad_probes():
    server, c = _client()
    r = c.post("/api/probe", json={"kind": "greet", "value": "x"}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    r = c.post("/api/run", headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    r = c.post("/api/probe", json={"kind": "nope", "value": "x"}, headers={"Origin": "http://localhost"})
    assert r.status_code == 400
    server._run["running"] = True
    try:
        assert c.post("/api/probe", json={"kind": "greet", "value": "x"}).status_code == 409
    finally:
        server._run["running"] = False
