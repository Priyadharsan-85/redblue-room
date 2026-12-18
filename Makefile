PY ?= python3

.PHONY: install install-band demo test target dashboard band reset

install:            ## core deps (enough for the zero-credentials demo + tests)
	$(PY) -m pip install -r requirements.txt

install-band:       ## + Band SDK for the real multi-agent room
	$(PY) -m pip install -r requirements-band.txt

demo:               ## one command: target + dashboard + 3 agents, local transport
	$(PY) scripts/demo.py

test:
	$(PY) -m pytest -q

target:             ## the deliberately vulnerable app (127.0.0.1:5050)
	$(PY) -c "from redblue import config; config.ensure_app_file()"
	$(PY) target_app/app.py

dashboard:          ## live UI at http://127.0.0.1:5070
	$(PY) dashboard/server.py

band:               ## all three agents as Band participants (needs agent_config.yaml)
	$(PY) -m redblue.band_runtime all

reset:              ## restore the vulnerable target, clear logs/reports
	$(PY) scripts/reset.py
