# Demo video script (target 4:30, hard limit 5:00)

Two ways to record. **Option A is the one to submit** (it shows the real Band room). Option B needs no Band account and
is the safe fallback; `docs/ui-walkthrough.mp4` is a ready-made capture you can talk over.

Run `python scripts/reset.py` before every take. A whole run takes seconds, so retakes are cheap.

## Option A - real Band room (recommended)

Setup, once:
```bash
python scripts/doctor.py
python scripts/reset.py && python dashboard/server.py     # live UI on http://127.0.0.1:5070, also starts the test app
python -m redblue.band_runtime all                         # Red + Blue + Referee join your Band room
```
Put the Band room on the left half of the screen and `http://127.0.0.1:5070/?captions=1` on the right half. The
dashboard fills by itself while the agents talk, so you do not click Run in this option.

| Time | On screen | Say |
|---|---|---|
| 0:00-0:20 | Dashboard, empty (three unlit diyas) | "A single agent can attack, or defend, or judge. But a fix is only real if all three agree. This is Red/Blue Room: three agents that attack, defend and referee a test app inside a shared Band room." |
| 0:20-0:45 | `docs/architecture.png` | "Red exploits, Blue reads the audit log and patches the real code, and the Referee refuses to certify until Red fails to break it again. They hand work over with @mentions and attach structured evidence." |
| 0:45-1:20 | **Try it yourself** tab: fire *Event handler* | "This is the test app, running on my own machine. Here is a real attack on it: a script payload. The page printed it back as live HTML, so it works. Red is hard-scoped to local targets." |
| 1:20-1:35 | Type in Band: `@Red Agent scan http://127.0.0.1:5050` | "Now I just ask Red to scan." |
| 1:35-2:15 | Findings arrow, Issues in the Results tab | "Red crawled the app and found three weaknesses. The SQL injection even exposed hidden internal records. It hands Blue the evidence, and you can see Red's diya light as it works." |
| 2:15-3:00 | Blue's retest request, Code changes | "Blue found all three attacks in the app's own log, patched the real source code, and asked Red to retest, with the Referee copied in. These are the exact diffs." |
| 3:00-3:40 | **The thick yellow Challenge arrow** (pause on it) | "This is the key moment. Blue's first XSS fix only strips script tags. Red gets through with a different payload. The Referee does not rubber-stamp it. It challenges Blue, and Blue switches to proper output encoding." |
| 3:40-4:05 | Verified, fireworks, three lit lamps. **Try it yourself**: fire *Event handler* again | "Verified: three found, three detected, three fixed after two rounds. And here is the same attack from before. Now it is blocked, because Blue patched the real code." |
| 4:05-4:30 | Terminal: `python -m pytest -q` (35 passed) | "It is all tested, including full end-to-end loops. Lyzr writes Blue's remediation advice and the executive summary, and Band is the collaboration layer. Thank you." |

## Option B - dashboard only (no Band account)

```bash
python dashboard/server.py
```
Open `http://127.0.0.1:5070/?captions=1`, start your screen recorder and follow the same table, clicking **Run
simulation** instead of typing in Band (the run takes about 35 seconds). Say clearly that the Band hookup is in
`docs/BAND_SETUP.md`.

## Tips
- Keep the Challenge arrow on screen for a few seconds. It is the proof that the agents genuinely collaborate.
- Click any arrow to open the full message and its JSON envelope if you want to show the protocol.
- Use Pause and Step to slow the replay down at the challenge. Speed 0.5x also helps.
- Click an agent's name to spotlight only its messages. Click a lamp to highlight one issue.
- Windows recording: Win+G (Xbox Game Bar) or OBS. Export MP4, under 5 minutes.
