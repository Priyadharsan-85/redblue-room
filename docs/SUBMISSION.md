# Submission text (paste into the HiDevs form - adjust fields to what the form asks)

## Project name
Red/Blue Room - agents that attack, defend and referee each other

## Track
Security - Attack & Defend

## One-liner
Three AI agents in a shared Band room: Red exploits a test app, Blue detects the attacks and patches the code, and a Referee refuses to certify any fix until Red - now a smarter attacker - can no longer break it.

## Short description (about 100 words)
Red/Blue Room is a multi-agent security exercise. A Red agent crawls a deliberately vulnerable local app and exploits SQL injection, reflected XSS and an IDOR, handing Blue structured evidence over Band with @mentions. Blue detects each attack in the app's audit log, edits the target's real source to patch it, hot-reloads the app, and asks Red to retest, CC'ing a Referee agent. The Referee only certifies a fix when Red fails to bypass it; when Red does (Blue's first XSS patch is a weak blacklist), the Referee challenges Blue and Blue escalates. Red is hard-scoped to loopback, and everything runs in a controlled environment.

## What problem does it solve?
Security fixes are routinely declared done without anyone re-attacking them. Here the attacker, defender and reviewer are separate agents with separate responsibilities, and a verdict requires evidence from all three - closer to how a real red-team/blue-team/purple-team exercise works.

## Why multi-agent
No agent can finish alone: Red cannot fix or know whether it was detected, Blue cannot judge the strength of its own fix, and the Referee can only decide on evidence the others send. The collaboration includes real feedback loops (retest -> challenge -> stronger patch), not a one-way pipeline.

## How sponsor platforms are used
- **Band:** all three agents are Band SDK participants (`Agent.from_config` + `SimpleAdapter`). Handoffs, retest requests, CC visibility and challenges are Band messages with multi-agent @mentions carrying JSON envelopes; the room transcript is the audit trail.
- **Lyzr:** a Lyzr Studio agent (Inference v3 chat API) writes Blue's remediation advice per patch and the Referee's executive summary; falls back to built-in text without a key.

## Tech stack
Python 3.10+, Band SDK, Lyzr Agent API, Flask (target + live dashboard over Server-Sent Events), asyncio, pytest (35 tests including end-to-end loops).

## What judges can click (1 minute)
Open http://127.0.0.1:5070. On the **Try it yourself** tab, fire the "Event handler" attack: it works on the original code. Press **Run simulation** and watch each agent's diya light up as Red, Blue and the Referee hand work to each other. The Referee's challenge is the thick yellow arrow. When the run is Verified (fireworks), fire the same attack again: Blue's patch now stops it. Use Play, Pause, Step or click a dot to replay any message.

## Honest scope
The agents are autonomous programs with deterministic decision logic, so the demo is reproducible and needs no keys. The LLM touchpoints are the optional Lyzr calls. Blue's patches come from a realistic ladder (weak fix first, correct fix second); the agent interface is where LLM-generated patches and payloads plug in. The target is a three-vulnerability toy app.

## What we would build next
LLM-written patches that Red's retest has to defeat, an adaptive Red that invents new bypass payloads, more vulnerability classes (path traversal, CSRF, weak sessions), a regression check so fixes do not break normal features, and a human approval step in the Band room before Blue ships a patch.

## How to run (2 minutes, no keys)
```
pip install -r requirements.txt
python scripts/demo.py
```
Open http://127.0.0.1:5070 and click Run simulation (or run `python scripts/demo.py`). Real Band room: see docs/BAND_SETUP.md.

## Links
- GitHub repo: <PASTE PUBLIC REPO URL>
- Demo video (<= 5 min): <PASTE VIDEO URL>
- Architecture diagram: docs/architecture.png
- Dashboard screenshots: docs/dashboard.png, docs/dashboard-try.png (UI capture: docs/ui-walkthrough.mp4)
- Sample report: docs/sample-report.md

## Safety statement
Attacks run only against a toy app bound to 127.0.0.1; the Red agent refuses any non-loopback target (enforced and unit-tested). No third-party systems are touched.
