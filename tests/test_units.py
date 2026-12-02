from pathlib import Path

import pytest

from redblue.blue import detect
from redblue.guard import TargetNotAllowed, assert_local_target
from redblue.patches import PATCHES, apply_patch, current_level, make_diff, next_patch
from redblue.protocol import Envelope, extract, parse_human_scan, render

VULN_SRC = (Path(__file__).resolve().parent.parent / "target_app" / "app.vulnerable.py").read_text()


# ---- scope guard ----------------------------------------------------------
@pytest.mark.parametrize("url", ["http://example.com", "http://10.0.0.5:5050", "http://192.168.1.10",
                                 "https://github.com", "ftp://127.0.0.1", "http://127.0.0.1.evil.com"])
def test_guard_blocks_non_loopback(url):
    with pytest.raises(TargetNotAllowed):
        assert_local_target(url)


@pytest.mark.parametrize("url", ["http://127.0.0.1:5050", "http://localhost:8080/", "http://[::1]:5050"])
def test_guard_allows_loopback(url):
    assert assert_local_target(url)


# ---- protocol -------------------------------------------------------------
def test_envelope_roundtrip():
    env = Envelope(type="findings", case_id="case-1", frm="red", to="blue", round=1,
                   body={"findings": [{"id": "F-1", "payload": "x%' OR '1'='1' --"}]}, cc=["referee"])
    text = render(env, "Red here. **bold** and `code`")
    back = extract(text)
    assert back and back.type == "findings" and back.to == "blue" and back.cc == ["referee"]
    assert back.body["findings"][0]["payload"] == "x%' OR '1'='1' --"


def test_extract_ignores_plain_chat_and_bad_json():
    assert extract("just chatting") is None
    assert extract("```json\n{not json}\n```") is None
    assert extract('```json\n{"type":"unknown","case_id":"x"}\n```') is None


def test_parse_human_scan():
    assert parse_human_scan("@Red Agent scan http://127.0.0.1:5050", "http://d") == "http://127.0.0.1:5050"
    assert parse_human_scan("please scan", "http://default") == "http://default"
    assert parse_human_scan("hello there", "http://default") is None


# ---- patches --------------------------------------------------------------
def test_every_patch_applies_to_the_vulnerable_source_in_order():
    for vuln, ladder in PATCHES.items():
        src = VULN_SRC
        for rung in ladder:
            assert current_level(vuln, src) == rung.level - 1
            nxt = next_patch(vuln, src)
            assert nxt == rung
            new_src = apply_patch(src, rung)
            assert new_src != src
            assert make_diff(src, new_src).startswith("--- a/app.py")
            compile(new_src, "app.py", "exec")  # must stay valid Python
            src = new_src
        assert next_patch(vuln, src) is None


def test_all_patches_compose():
    src = VULN_SRC
    for ladder in PATCHES.values():
        for rung in ladder:
            src = apply_patch(src, rung)
    compile(src, "app.py", "exec")


# ---- detection ------------------------------------------------------------
def _e(path, query="", user=None, owner=None, status=200, sql_error=None):
    return {"ts": 1.0, "method": "GET", "path": path, "query": query, "user": user,
            "resource_owner": owner, "status": status, "sql_error": sql_error}


def test_detection_fires_on_attacks_and_not_on_benign_traffic():
    findings = [
        {"id": "F-1", "vuln_type": "sqli", "endpoint": "/search"},
        {"id": "F-2", "vuln_type": "xss", "endpoint": "/greet"},
        {"id": "F-3", "vuln_type": "idor", "endpoint": "/api/invoices/{id}"},
    ]
    benign = [_e("/search", "q=widget"), _e("/greet", "name=Priya"),
              _e("/api/invoices/1", user="alice", owner="alice")]
    assert not any(d["detected"] for d in detect(findings, benign))

    attacks = [
        _e("/search", "q=x%25%27+OR+%271%27%3D%271%27+--"),
        _e("/greet", "name=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E"),
        _e("/api/invoices/3", user="alice", owner="bob"),
    ]
    assert all(d["detected"] for d in detect(findings, attacks))


def test_detection_catches_comment_obfuscated_sqli_and_db_errors():
    f = [{"id": "F-1", "vuln_type": "sqli", "endpoint": "/search"}]
    assert detect(f, [_e("/search", "q=x%25%27%2F**%2FOR%2F**%2F1%3D1--")])[0]["detected"]
    assert detect(f, [_e("/search", "q=%27", status=500, sql_error="unrecognized token")])[0]["detected"]
