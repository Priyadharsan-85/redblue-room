"""Lyzr integration, verified against a stubbed HTTP layer (no key needed)."""
from types import SimpleNamespace

from redblue import lyzr_client
from redblue.blue import BlueAgent
from redblue.lyzr_client import LyzrClient
from redblue.patches import PATCHES


def test_disabled_without_credentials_and_never_calls_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network must not be touched")
    monkeypatch.setattr(lyzr_client.requests, "post", boom)
    c = LyzrClient(api_key="", agent_id="")
    assert not c.enabled and c.ask("hi") is None


def test_request_shape_matches_lyzr_inference_v3(monkeypatch):
    seen = {}

    def fake_post(url, headers, json, timeout):
        seen.update(url=url, headers=headers, json=json)
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"response": " Use encoding. "})

    monkeypatch.setattr(lyzr_client.requests, "post", fake_post)
    c = LyzrClient(api_key="k-123", agent_id="agent-9")
    assert c.ask("explain", session="s1") == "Use encoding."
    assert seen["url"].endswith("/v3/inference/chat/")
    assert seen["headers"]["x-api-key"] == "k-123"
    assert seen["json"]["agent_id"] == "agent-9" and seen["json"]["message"] == "explain"
    assert seen["json"]["session_id"].startswith("agent-9-")


def test_failures_degrade_gracefully(monkeypatch):
    monkeypatch.setattr(lyzr_client.requests, "post", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down")))
    assert LyzrClient(api_key="k", agent_id="a").ask("x") is None


def test_blue_uses_lyzr_advice_when_available_and_falls_back_otherwise(monkeypatch):
    finding = {"id": "F-1", "vuln_type": "xss", "title": "Reflected XSS", "cwe": "CWE-79", "endpoint": "/greet"}
    patch = PATCHES["xss"][1]
    on = LyzrClient(api_key="k", agent_id="a")
    monkeypatch.setattr(on, "ask", lambda *a, **k: "Encode on output; watch for DOM sinks.")
    assert BlueAgent(lyzr=on)._advice(finding, patch, None) == ("Encode on output; watch for DOM sinks.", "lyzr")
    off = LyzrClient(api_key="", agent_id="")
    text, source = BlueAgent(lyzr=off)._advice(finding, patch, None)
    assert source == "builtin" and text == patch.rationale
