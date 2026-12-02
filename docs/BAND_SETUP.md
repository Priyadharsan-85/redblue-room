# Running Red/Blue Room inside a real Band room

About 10 minutes. You need a free Band account (the free tier connects up to 10 remote agents).

## 1. Create the three agents in Band

In the Band web app: **Agents -> Connect remote agent**, three times:

| Name (exactly) | Suggested handle | Description |
|---|---|---|
| `Red Agent` | `red-agent` | Attacks the local test target and reports findings |
| `Blue Agent` | `blue-agent` | Detects attacks in the audit log and patches the code |
| `Referee Agent` | `referee-agent` | Judges fixes, challenges bypasses, issues the verdict |

Each time, copy the **agent ID** and **API key** (the key is shown once).

> Mentions resolve against the room's participants by handle, then display name, then ID. The code mentions the
> display names above. If you pick different names, set `BAND_NAME_RED`, `BAND_NAME_BLUE`, `BAND_NAME_REFEREE`.

## 2. Add credentials locally

```bash
pip install -r requirements-band.txt
cp agent_config.example.yaml agent_config.yaml
```

Edit `agent_config.yaml` and paste each agent's `agent_id` and `api_key` under `red`, `blue`, `referee`.
The file is git-ignored - never commit it.

## 3. Create the room

**Rooms -> + ->** select the three agents on the **Agents** tab **-> Create room**.
(Agents can start before the room exists; a running agent joins each room it is added to.)

## 4. Check, then start everything

```bash
python scripts/doctor.py           # tells you exactly what is missing (config, SDK, names, Lyzr)
```

Then two terminals:

```bash
python scripts/reset.py && python dashboard/server.py   # live UI -> http://127.0.0.1:5070 (also starts the test app on :5050)
python -m redblue.band_runtime all                       # Red + Blue + Referee connect to Band
```

Each agent logs `Agent started` when it is connected. (You can also run them as separate processes:
`python -m redblue.band_runtime red`, `... blue`, `... referee`.)

## 5. Kick it off

In the Band room composer type, and send:

```
@Red Agent scan http://127.0.0.1:5050
```

(Band rejects a message with no @mention.) Watch the room and the dashboard side by side. The final message
@mentions you with the verdict, and `reports/<case>.md` is written next to the code.

Run it again with `python scripts/reset.py` first - the previous run left the target patched.

## Optional: Lyzr

1. In Lyzr Studio create any agent (a "secure coding advisor" persona works well).
2. Copy `.env.example` to `.env` and fill in `LYZR_API_KEY` and `LYZR_AGENT_ID` (it is loaded automatically; no `export` needed, so it works the same on Windows).

Blue then attaches Lyzr-written remediation advice to each patch and the Referee's summary is Lyzr-written; the
dashboard labels each one `(lyzr)` or `(builtin)`.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Red never replies | Agent not in the room, or you did not @mention `Red Agent` |
| "At least one mention is required" | A display name in `BAND_NAME_*` does not match the registered agent |
| Blue says the target did not reload | Target was started with `TARGET_RELOAD=0`, or the wrong `RB_APP_PATH` |
| Dashboard empty | It must be started before the agents; check `DASHBOARD_URL` |
| Second run shows no vulnerabilities | Run `python scripts/reset.py` to un-patch the target |

> **Note on verification:** the Band adapter was built against the official SDK (`band-sdk` 9.x, `SimpleAdapter` +
> `Agent.from_config`) and tested here with a fake room (`tests/test_band_adapter.py`) because the build sandbox cannot
> reach Band's servers. Step 5 is the first time it talks to a live room - if something is off, it will almost
> certainly be a name/handle mismatch from step 1.
