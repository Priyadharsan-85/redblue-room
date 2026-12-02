# Submit checklist (deadline: 2 Dec 2026, 10:00 PM IST)

Do these in order. Each one is something only you can do. Everything else is already in the repo.

## 1. Check your machine (2 min)
```bash
pip install -r requirements.txt -r requirements-band.txt
python scripts/doctor.py
```
Fix every `[FAIL]` line. The only expected one before step 2 is `agent_config.yaml not found`.

## 2. Connect Band (30-60 min, the one untested step)
Follow `docs/BAND_SETUP.md`: create `Red Agent`, `Blue Agent`, `Referee Agent` in Band, paste the IDs and keys into
`agent_config.yaml`, create a room with all three. Run `python scripts/doctor.py` again, then:
```bash
python scripts/reset.py && python dashboard/server.py
python -m redblue.band_runtime all
```
In the room send: `@Red Agent scan http://127.0.0.1:5050` and confirm all three agents answer and the dashboard fills.
If anything is off it is almost always a name mismatch (see Troubleshooting in BAND_SETUP).

## 3. Lyzr (optional, 10 min)
Create any agent in Lyzr Studio, copy `.env.example` to `.env`, fill `LYZR_API_KEY` and `LYZR_AGENT_ID`, run doctor again.

## 4. Record the video (up to 5 min)
Follow `docs/DEMO_SCRIPT.md` (Option A: Band room on the left, dashboard on the right, `/?captions=1`). Do one dry run.
Run `python scripts/reset.py` before every take. Export MP4, upload it, copy the link.
No Band account in time? Option B in the script records the dashboard alone; `docs/ui-walkthrough.mp4` is a ready-made capture to talk over.

## 5. Put the code on GitHub (5 min)
```bash
git init && git add . && git commit -m "Red/Blue Room: attack, defend and referee agents on Band"
git branch -M main
git remote add origin https://github.com/<your-handle>/redblue-room.git
git push -u origin main
```
Make the repo **public**. `agent_config.yaml` and `.env` are git-ignored; check `git status` shows neither.

## 6. Submit
Paste the fields from `docs/SUBMISSION.md` into the HiDevs form. Add the repo link, the video link, and attach
`docs/architecture.png`. If the platform offers the Architecture Copilot or the Dr. Agent repo evaluation, run them
once on the pushed repo and fix anything they flag.

## 7. If you are shortlisted (announced 3 Dec, 10 PM IST)
Finale is 5 Dec at OJone, Bengaluru. Bring the laptop with the repo already installed (`python scripts/demo.py` works
offline), the sample report, and a 3-sentence pitch you can say from memory.
