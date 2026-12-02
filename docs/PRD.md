# PRD: Red/Blue Room

## 1. Problem
Security fixes are often declared done without anyone re-attacking them. Developers patch a vulnerability, nobody verifies the patch against a determined attacker, and weak fixes (blacklists, partial escaping) ship to production.

## 2. Goal
An autonomous attack-defend-verify loop: a fix is accepted only after an independent attacker fails to break it, and every step is recorded as evidence.

## 3. Users
- Developers and small teams without a dedicated security team
- Security learners and educators running red/blue/purple-team exercises
- Hackathon judges evaluating the demo

## 4. Agents and responsibilities
| Agent | Responsibility | Cannot do alone |
|---|---|---|
| Red Agent | Crawls the target, exploits SQL injection, reflected XSS and IDOR, sends evidence, retests patches | Fix code or know if it was detected |
| Blue Agent | Detects attacks in the audit log, patches the real source, hot-reloads the app, requests retest | Judge the strength of its own fix |
| Referee Agent | Compares Red's retest with Blue's report, challenges weak fixes, issues the final verdict and report | Generate evidence itself |

## 5. Core flow
1. Human sends `@Red Agent scan` in a Band room.
2. Red attacks and sends findings to Blue (@mention).
3. Blue detects and patches, then asks Red to retest, CC'ing the Referee.
4. Red retests and reports the result to the Referee.
5. If an exploit still works, the Referee challenges Blue with the bypass and the loop repeats (max 3 rounds).
6. The Referee posts the verdict (VERIFIED / UNRESOLVED) to the human and writes `reports/<case>.md`.

## 6. Functional requirements
- FR1: Red detects 3 vulnerability classes on the target (SQLi, XSS, IDOR).
- FR2: Blue detects each attack from the audit log with a named rule.
- FR3: Blue modifies real source code and confirms the app reloaded.
- FR4: Referee certifies a fix only after a failed retest; challenges any bypass.
- FR5: All agent communication is structured messages (JSON envelopes) with @mentions in a Band room.
- FR6: Live dashboard shows every message, the round, and per-vulnerability status; supports replay.
- FR7: Optional Lyzr agent writes remediation advice and the executive summary.
- FR8: Markdown report per case.

## 7. Non-functional requirements
- Safety: Red only attacks loopback (127.0.0.1) targets; enforced and unit-tested.
- Reproducible: runs offline with no keys (`python scripts/demo.py`).
- Reliable: 35 automated tests including end-to-end loops; CI on every push.
- Secrets: agent keys live in git-ignored `agent_config.yaml` / `.env`.

## 8. Architecture
Python agents (asyncio) behind one transport-agnostic interface, with two transports: an in-process bus for the demo and the Band SDK (`Agent.from_config` + `SimpleAdapter`) for live rooms. A Flask target app (deliberately vulnerable, hot-reloading) and a Flask dashboard streaming events over Server-Sent Events. See `docs/architecture.png`.

## 9. Success metrics
- Run ends VERIFIED with 3/3 vulnerabilities found, detected, fixed and re-attacked.
- At least one weak patch is caught by the Referee and replaced.
- Full run completes in under 2 minutes.

## 10. Out of scope / next
LLM-generated patches and adaptive payloads, more vulnerability classes (path traversal, CSRF, sessions), regression checks, and human approval in the Band room before Blue ships a patch.
