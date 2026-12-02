# Red/Blue Room

**Three AI agents attack, defend and referee a target - and none of them can finish the job alone.**
Built for the *Diwali Festiverse - Agent-to-Agent Hackathon*, **Security track (Attack & Defend)**.

![The Diwali-themed live dashboard: each agent is a diya that lights up as it acts, every message is an arrow, one lamp per issue lights when its fix holds](docs/dashboard.png)

*Screen capture of one full run: [`docs/ui-walkthrough.mp4`](docs/ui-walkthrough.mp4). Architecture: [`docs/architecture.png`](docs/architecture.png).*

A **Red agent** exploits a deliberately vulnerable app, a **Blue agent** detects the attacks in the app's audit log
and patches the source code, and a **Referee agent** refuses to certify any fix until Red - now a smarter attacker -
fails to break it again. All three talk to each other as participants in a shared **Band** room, handing work
over with `@mentions`, sharing structured evidence, and pushing back when a fix doesn't hold.

```
You:      @Red Agent scan http://127.0.0.1:5050
Red:      @Blue Agent  found 3 issues (SQLi, XSS, IDOR) - evidence + repro attached
Blue:     @Red Agent @Referee Agent  detected 3/3 in the audit log, patched the code, retest please
Red:      @Referee Agent  F-2 (XSS) STILL EXPLOITABLE via <img onerror=...>
Referee:  @Blue Agent  CHALLENGE - your <script> filter was bypassed, round 2 is on you
Blue:     @Red Agent @Referee Agent  switched to output encoding, retest please
Referee:  @You  VERDICT: VERIFIED - 3/3 detected, 3/3 fixed, 2 rounds
```

## Why it needs three agents

| Agent | Owns | Cannot do alone |
|---|---|---|
| **Red** | Recon, exploitation, adaptive retesting with bypass variants | Know whether defenders *saw* it, or fix anything |
| **Blue** | Detection rules over the audit log, code patches, hot-reload | Know whether its fix is actually strong enough |
| **Referee** | Verdict, challenges, the final report | Attack or patch - it can only judge the evidence the others send |

The interesting behaviour is the **challenge loop**: Blue's first XSS patch is the quick fix most teams reach for
(strip `<script>`). Red's retest walks around it with an event-handler payload, the Referee turns that into a
challenge, and Blue has to escalate to proper output encoding. That feedback cycle - not a one-way pipeline - is the point.

## How it works

```mermaid
sequenceDiagram
    actor You
    participant R as Red Agent
    participant B as Blue Agent
    participant F as Referee Agent
    participant T as Target app (127.0.0.1)
    You->>R: @Red Agent scan <target>
    R->>T: crawl, then probe SQLi / XSS / IDOR
    R->>B: @Blue findings (evidence, payload, repro)
    B->>T: read audit log, run detection rules
    B->>T: patch source, app hot-reloads
    B->>R: @Red retest (cc @Referee: detections, patches)
    R->>T: retest original payload + bypass variants
    R->>F: @Referee retest_result
    F-->>B: @Blue CHALLENGE (fix bypassed)
    B->>T: stronger patch
    B->>R: @Red retest (cc @Referee)
    R->>F: @Referee retest_result (all fixed)
    F->>You: @You final report: VERIFIED
```

```mermaid
flowchart LR
    subgraph Band room
      R[Red Agent] <-->|@mentions + JSON envelopes| B[Blue Agent]
      B -->|cc| F[Referee Agent]
      R --> F
      F -->|challenge| B
    end
    R -->|HTTP, loopback only| T[(Vulnerable target)]
    T -->|audit log .jsonl| B
    B -->|source patch + hot reload| T
    B -.->|remediation advice| L[Lyzr agent]
    F -.->|executive summary| L
    R & B & F -.->|events| D[Live dashboard]
```

**Messages** are human-readable text plus one fenced JSON envelope (`type`, `case_id`, `to`, `cc`, `round`, `body`).
People in the Band room read the summary; agents parse the JSON. Routing is done twice on purpose: Band `@mentions`
deliver the message, and the envelope's `to` field decides who *acts* - a CC'd agent only observes. See
[`redblue/protocol.py`](redblue/protocol.py).

**Transport-agnostic agents.** `red.py`, `blue.py` and `referee.py` know nothing about Band. Two transports run the
*same* agent code: [`band_runtime.py`](redblue/band_runtime.py) (real Band room, via the official `band-sdk`) and
[`local_runtime.py`](redblue/local_runtime.py) (asyncio queues, zero credentials).

## Sponsor platforms

- **Band** - the collaboration layer, not a notification hook. Every agent is a `band` SDK participant
  (`Agent.from_config` + a `SimpleAdapter`). Handoffs, retest requests, CC visibility and challenges all travel as Band
  messages with multi-agent `@mentions`; the room transcript *is* the audit trail. Setup: [`docs/BAND_SETUP.md`](docs/BAND_SETUP.md).
- **Lyzr** - Blue's remediation advice for each patch and the Referee's executive summary come from a Lyzr Studio
  agent via the Inference v3 chat API ([`lyzr_client.py`](redblue/lyzr_client.py)). Optional: with no key, built-in text is
  used and everything still runs. Set `LYZR_API_KEY` + `LYZR_AGENT_ID`.

## Quick start (no accounts, no keys)

Requires Python 3.10+.

```bash
pip install -r requirements.txt
python scripts/demo.py          # or: make demo
```

That resets the target, starts it and the dashboard, runs the three agents, prints the transcript and writes
`reports/case-*.md`. Open **http://127.0.0.1:5070** while it runs. Add `--no-keep` to exit when finished.

The dashboard also runs the whole thing by itself: start only `python dashboard/server.py` (it also starts the
vulnerable test app), open the page and click **Run simulation**.

### The dashboard (Diwali theme, fully interactive)

Each agent is a **diya** that lights up when it acts. Every message between agents is drawn as an arrow; the thick
yellow arrow is the Referee's challenge, dashed arrows are copies so the Referee can watch.

| Try this | What it does |
|---|---|
| **Run simulation** | Restores the vulnerable app, starts it if needed and plays the whole run at a followable pace |
| **Play, Pause, Step, Back, speed, click a dot** | Replay the run message by message, or jump to any message (keys: space, left and right arrows) |
| **Click an agent's name** | Spotlight: everything that agent is not involved in fades back |
| **Click a lamp or an issue** | Highlights that issue in the diagram. One lamp per issue lights when its fix holds |
| **Click any arrow** | Opens the full message and the JSON envelope the agents exchanged |
| **Try it yourself** tab | Fire SQL injection, XSS or an IDOR request at the real test app, run the simulation, then fire the same attack again and watch Blue's patch stop it |
| **Verified** | Fireworks. Click the word *Verified* for an encore |
| **Captions** (key: c) | Plain-language subtitles for screen recordings. `?pace=0` shows everything instantly, `?pace=2` slows it down |

Before you record or submit, run `python scripts/doctor.py`. It checks Python and packages, your Band config, Lyzr
(if set) and a full local run in about ten seconds.

```bash
python -m pytest -q             # 35 tests, ~7 s, includes full end-to-end loops
```

## Run it in a real Band room

```bash
pip install -r requirements-band.txt
cp agent_config.example.yaml agent_config.yaml   # paste the IDs/keys Band gives you
python scripts/doctor.py                                   # checks your setup first
python scripts/reset.py && python dashboard/server.py &   # live UI (also starts the vulnerable target)
python -m redblue.band_runtime all                         # Red + Blue + Referee join Band
```

Then, in your Band room: **`@Red Agent scan http://127.0.0.1:5050`**. Full walkthrough in [`docs/BAND_SETUP.md`](docs/BAND_SETUP.md).

## What the agents actually do

- **Red** crawls the app, maps injectable parameters, discovers a demo login and an object-ID route, then runs
  boolean/error-based SQLi probes, a reflected-XSS marker probe, and authenticated ID enumeration. Every finding carries
  concrete evidence and a `curl` repro. On retest it tries the original payload *and* known bypass variants.
- **Blue** parses the app's JSON audit log and applies three detection rules (`SQLI-001`, `XSS-001`, `IDOR-001`),
  correlating log hits to each finding. It then edits the target's real source file (unified diff shown in the
  dashboard and saved under `artifacts/`), waits for the app to hot-reload, and requests a retest.
- **Referee** records Blue's detections and patches, judges Red's retest, challenges failed fixes (up to
  `RB_MAX_ROUNDS`), and writes `reports/<case>.md` + `.json` with the round log and patches.

Results of the bundled run: 3 vulnerabilities found, 3/3 detected, 3/3 fixed, 2 rounds (XSS needed the escalation),
and an independent fresh scan of the hardened app finds nothing (`tests/test_e2e.py`).

## Safety and scope

This is an attack-and-defend *simulation in a controlled environment*, as the brief asks.
- Red is hard-scoped to loopback: `guard.assert_local_target` refuses any host except `127.0.0.1`, `localhost`, `::1`
  (tested, including look-alikes such as `127.0.0.1.evil.com`).
- The target is a toy app that binds to `127.0.0.1` only. Never deploy it.
- Payloads are standard textbook probes; the project ships no exploit chains, no scanners for third-party software,
  and no persistence.
- The dashboard's *Try it yourself* panel only reaches the three known endpoints of the test app, only on loopback,
  with short payloads, and the dashboard refuses cross-site POSTs (all tested in `tests/test_probe.py`).

## Honest limitations

- The agents are autonomous programs with deterministic decision logic - no LLM is required to run the loop. The LLM
  touchpoints today are the optional Lyzr calls (remediation advice, executive summary).
- Blue's patches come from a fixed ladder per vulnerability class (written to be realistic: a weak fix first, a correct
  fix second) so demos are reproducible. The `AgentCore` interface is where an LLM-generated patch or payload policy can plug in.
- Detection is rule-based over one audit log; the target is a three-vulnerability toy app.

## Layout

```
redblue/            protocol, red.py, blue.py, referee.py, patches.py, guard.py,
                    band_runtime.py (Band transport), local_runtime.py, lyzr_client.py
target_app/         the deliberately vulnerable Flask app (+ pristine copy for reset)
dashboard/          Flask + SSE server and a single-file UI
scripts/            demo.py (one command), reset.py, doctor.py (pre-flight check)
tests/              35 tests: guard, protocol, patches, detection, Band adapter (fake room), Lyzr (stubbed),
                    hand-fired attack panel and its limits, e2e
docs/               architecture.png/.svg, BAND_SETUP.md, DEMO_SCRIPT.md, SUBMISSION.md, sample report
```

MIT licensed.
