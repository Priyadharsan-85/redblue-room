"""The Band transport, exercised with a fake room (no network, no credentials)."""
import asyncio
from types import SimpleNamespace

import pytest

pytest.importorskip("band")

from redblue import config  # noqa: E402
from redblue.band_runtime import BandAgentAdapter  # noqa: E402
from redblue.base import AgentCore  # noqa: E402
from redblue.protocol import Envelope, Out, extract, render  # noqa: E402


class FakeTools:
    def __init__(self):
        self.sent, self.no_reply_reasons = [], []

    async def send_message(self, content, mentions=None):
        self.sent.append((content, mentions))

    async def no_reply(self, reason=None):
        self.no_reply_reasons.append(reason)


class StubCore(AgentCore):
    def __init__(self, role, outs=None):
        self.role, self.outs, self.handled, self.observed = role, outs or [], [], []

    async def handle(self, env):
        self.handled.append(env)
        return self.outs

    async def observe(self, env):
        self.observed.append(env)


def msg(content, sender="Priya"):
    return SimpleNamespace(content=content, sender_name=sender)


def run(adapter, message, tools):
    asyncio.run(adapter.on_message(message, tools, None, None, None, is_session_bootstrap=False, room_id="r1"))


def test_human_scan_message_reaches_red_and_findings_are_mentioned_to_blue():
    out_env = Envelope(type="findings", case_id="c1", frm="red", to="blue", body={"findings": []})
    core = StubCore("red", [Out(out_env, ["blue"], "Red here.")])
    tools = FakeTools()
    run(BandAgentAdapter(core, "red"), msg("@Red Agent scan http://127.0.0.1:5050"), tools)

    assert core.handled[0].type == "scan_request"
    assert core.handled[0].body["target"] == "http://127.0.0.1:5050"
    assert core.handled[0].requested_by == "Priya"
    content, mentions = tools.sent[0]
    assert mentions == [config.NAMES["blue"]]
    assert extract(content).type == "findings"


def test_message_with_two_mentions_blue_pings_red_and_cc_referee():
    env = Envelope(type="retest_request", case_id="c1", frm="blue", to="red", round=1, cc=["referee"])
    core = StubCore("blue", [Out(env, ["red", "referee"], "Blue here.")])
    tools = FakeTools()
    trigger = render(Envelope(type="findings", case_id="c1", frm="red", to="blue"), "x")
    run(BandAgentAdapter(core, "blue"), msg(trigger, "Red Agent"), tools)
    assert tools.sent[0][1] == [config.NAMES["red"], config.NAMES["referee"]]


def test_cc_only_agent_observes_silently():
    core = StubCore("referee")
    tools = FakeTools()
    cc = render(Envelope(type="retest_request", case_id="c1", frm="blue", to="red", cc=["referee"]), "x")
    run(BandAgentAdapter(core, "referee"), msg(cc, "Blue Agent"), tools)
    assert core.observed and not core.handled
    assert not tools.sent and tools.no_reply_reasons == ["observed"]


def test_final_report_mentions_the_human_who_asked():
    env = Envelope(type="final_report", case_id="c1", frm="referee", to="human", body={"verdict": "VERIFIED"})
    core = StubCore("referee", [Out(env, [], "Verdict", extra_mention_names=["Priya"])])
    tools = FakeTools()
    trigger = render(Envelope(type="retest_result", case_id="c1", frm="red", to="referee"), "x")
    run(BandAgentAdapter(core, "referee"), msg(trigger, "Red Agent"), tools)
    assert tools.sent[0][1] == ["Priya"]


def test_plain_chat_is_ignored():
    core = StubCore("blue")
    tools = FakeTools()
    run(BandAgentAdapter(core, "blue"), msg("hey team, thoughts?"), tools)
    assert not core.handled and not tools.sent


def test_agent_can_be_constructed_from_config(tmp_path):
    from band import Agent
    cfg = tmp_path / "agent_config.yaml"
    cfg.write_text('red:\n  agent_id: "00000000-0000-0000-0000-000000000001"\n  api_key: "band_a_test"\n')
    agent = Agent.from_config("red", adapter=BandAgentAdapter(StubCore("red"), "red"), config_path=cfg)
    assert agent is not None and not agent.is_running
