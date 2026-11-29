# 03 — Backend and API Regression

- **Protected Files Verified Untouched:** `git diff --stat` confirms zero modifications to `backend/*.py`, `backend/rules/*`, `datasets/*`, `backend/eventlens.db`, `README.md`, or `backend/test_*.py`.
- **API Endpoints Verified Unchanged (all `38` routes in `backend/main.py`):**
  - Health/Readiness: `/api/health`, `/api/ready`
  - Telemetry/Events: `/api/stats`, `/api/events`, `/api/events/scatter`, `/api/events/{id}`, `/api/upload`, `/api/clear`, `/api/reset-demo`, `/api/load-sample/{scenario_name}`
  - Alerts/Workflow/Graphs: `/api/alerts`, `/api/alerts/{id}`, `/api/alerts/{id}/workflow`, `/api/alerts/{id}/related`, `/api/alerts/{id}/entity-graph`, `/api/alerts/{id}/remap-mitre`
  - Cases/Playbooks: `/api/cases`, `/api/cases/{id}`, `/api/cases/{id}/notes`, `/api/playbooks/simulate`, `/api/playbooks/history`
  - Reports/MITRE/Rules: `/api/reports/pdf`, `/api/reports/pdf/{id}`, `/api/reports/validate`, `/api/reports/csv`, `/api/reports/json`, `/api/rules`, `/api/mitre/versions`, `/api/mitre/versions/compare`, `/api/mitre/coverage`, `/api/mitre/navigator`
- **Regression Results After Final UI Edits:**
  - `python -m pytest backend/ --ignore=backend/test_backend.py -v --tb=short`: **`129 passed in 36.42s`**
  - `python backend/run_demo_acceptance.py`: **`15/15` PASSED**
  - `python backend/run_acceptance_pilot.py`: **`20/20` PASSED (`3.92s`)**
