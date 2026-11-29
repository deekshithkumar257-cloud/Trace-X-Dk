# TraceX — Complete UI, Architecture & Deployment Baseline Audit

**Date:** 2026-11-29  
**Workspace Audited:** `c:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5`  
**Git Branch & Commit:** `clean-v5` at `68fe128` (`dk/clean-v5 -> https://github.com/deekshithkumar257-cloud/Trace-x.git`)  
**Audit Mode:** Strictly Read-Only (zero source/backend/database modifications made during Phase 1)

---

## 1. Technical Stack & Actual Installed Versions

| Layer | Technology / Dependency | Verified Version (`package.json` / `requirements.txt`) |
|---|---|---|
| **Frontend Framework** | React (`react`, `react-dom`) | `^18.3.1` |
| **Build Tool / Dev Server** | Vite (`vite`, `@vitejs/plugin-react`) | `^5.4.9` (`5.4.21` installed) |
| **Styling & Utilities** | Tailwind CSS, PostCSS, Autoprefixer, `clsx`, `tailwind-merge` | `^3.4.14`, `^2.1.1`, `^2.5.4` |
| **Iconography** | `lucide-react` | `^0.453.0` |
| **Graph Visualization** | `reactflow` | `^11.11.4` |
| **Charts** | `recharts` | `^2.13.0` |
| **Client PDF Fallback** | `jspdf`, `jspdf-autotable` | `^2.5.1`, `^3.8.2` |
| **Backend API** | Python 3.11.9, FastAPI, Uvicorn, Pydantic | `0.115.0`, `0.31.0`, `2.9.2` |
| **Database** | SQLite (`backend/eventlens.db` locally) | Foreign keys enabled (`PRAGMA foreign_keys = ON`) |
| **Server PDF Generator** | ReportLab + Pillow | `4.2.5` |

---

## 2. Architecture & Navigation Model

`frontend/src/App.jsx` manages a single-page application shell with **state-driven tab switching** (`activeTab`, 9 tabs + 5 modal workflows) rather than URL-path React Router routes:

- **Persistent Shell:**
  - `Navbar.jsx` (106 lines): Wordmark + `logo.png`, active investigation telemetry indicator (`eventCount`), `Upload Log File` modal trigger, `Export Report` modal trigger, `Load Demo Data` button, `Clear Data` button.
  - `Sidebar.jsx` (95 lines): 9 workspace tabs (`dashboard`, `scatter`, `alerts`, `timeline`, `traceback`, `inspector`, `mitre`, `cases`, `simulator`) + 1 action button (`reports` -> opens `ExportModal`), plus alert/case count badges and Evidence Integrity card.
- **Core State Orchestration (`App.jsx`):**
  - `refreshAllData()` concurrently fetches `GET /api/stats`, `GET /api/events?limit=1000`, `GET /api/alerts`, `GET /api/cases`.
  - Cross-module navigation: clicking an event from `Dashboard`, `AlertsList`, `EventTimeline`, `IncidentScatterPlot`, `TracebackGraph`, `AlertDetailModal`, or `IncidentGraphModal` calls `handleInspectEvent(ev, context)` and switches to `inspector` (with `returnAlertContext` back-navigation).

---

## 3. Complete Feature Inventory (All 16 Components)

| # | Feature / Module | Component (LOC) | User Interactions | API / Backend Dependency | Regression Verification |
|---|---|---|---|---|---|
| 1 | **App Shell & Header** | `Navbar.jsx` (106), `Sidebar.jsx` (95), `App.jsx` (366) | Tab switches, Upload modal, Export modal, Load Demo Data, Clear Data, Retry Connection | `GET /api/stats`, `GET /api/events`, `GET /api/alerts`, `GET /api/cases`, `POST /api/load-sample/canonical`, `POST /api/clear`, `POST /api/reset-demo` | Verify all 9 tabs + Export trigger + Clear/Load Demo buttons |
| 2 | **SOC Dashboard** | `Dashboard.jsx` (519) | 4 clickable KPI cards, empty-state Upload/Load Demo cards, Recharts Category BarChart, Recharts Severity Donut/PieChart, Suspicious Events shortcut list | Derived from `stats`, `events`, `alerts` | Render both empty & active states; click KPI cards & donut slices |
| 3 | **Log Explorer** | `IncidentScatterPlot.jsx` (1033) | Scatter vs Table view toggle, Category filter, Min Severity slider, Search input, Table sorting/pagination/row expand/ID copy, Recharts ScatterChart click-through to Inspector | Derived from `events` | Switch Scatter/Table modes, filter, sort, paginate, click point |
| 4 | **Correlated Alerts** | `AlertsList.jsx` (1252) | Severity filter, Search, Pagination, Expand card, Investigate inline view, Entity Graph modal (`onNavigateGraph`), Traceback jump, Create Case, Download PDF | `GET /api/alerts/{id}`, `POST /api/cases`, `GET /api/reports/pdf/{id}` | Filter, search, expand, open detail, open graph modal, create case |
| 5 | **Alert Detail Modal** | `AlertDetailModal.jsx` (511) | Expand/collapse priority breakdown, analyst checklist checkboxes, workflow status (`New`/`Triaged`/`Investigating`/`Resolved`/`Closed`), assignee, note submission, Playbooks jump, Traceback jump, Create Case, PDF download | `PUT /api/alerts/{id}/workflow`, `GET /api/reports/pdf/{id}` | Open modal, toggle priority breakdown, update workflow, close/reopen |
| 6 | **Incident Timeline** | `EventTimeline.jsx` (1122) | Alert selector, Category/Severity/Search filters, Cluster selector, Stage switcher, Technical details toggle, Raw log copy, Jump to Evidence Inspector | `GET /api/alerts/{id}` | Select alert, filter, navigate timeline stages, copy raw log |
| 7 | **Traceback Graph** | `TracebackGraph.jsx` (2360) | Interactive React Flow canvas (zoom, pan, drag, fitView, minimap, node/edge select), Incident selector, View sub-tabs, Stage slider, Timeline/Entity filters, PDF export, Evidence panel | `GET /api/alerts/{id}`, `GET /api/reports/pdf/{id}` | Verify React Flow canvas renders nodes/edges; drag/zoom/select node & edge |
| 8 | **Evidence Inspector** | `EvidenceInspector.jsx` (444) | Event filter/list selector, Normalized field grid vs Monospace Raw Log panel, Copy Raw Log button, Severity breakdown toggle, Return to Alert context button | Derived from `events` + `initialEvent` | Select event, toggle severity detail, copy raw log, return to alert |
| 9 | **MITRE ATT&CK Matrix** | `MitreMatrix.jsx` (710) | STIX version switcher, Import STIX modal, Navigator JSON download, 5 clickable coverage state cards, Search/Tactic/Platform/DC/DET/Validation/Deprecated filters, 48/page pagination, Technique DET→AN→DC chain panel | `GET /api/mitre/versions`, `POST /api/mitre/versions/{ver}/activate`, `POST /api/mitre/import`, `GET /api/mitre/coverage`, `GET /api/mitre/navigator` | Switch/filter techniques, paginate, inspect DET→AN→DC, verify 867/708/1773/109 |
| 10 | **Case Management** | `CaseManagement.jsx` (414) | Case selector, New Case modal (with linked alert checkboxes), Case status dropdown update, Add Case Note form, Tamper-evident hash-chained Audit Log display | `GET /api/cases/{id}`, `POST /api/cases`, `PUT /api/cases/{id}`, `POST /api/cases/{id}/notes` | Create case, update status, add note, verify audit hash entry |
| 11 | **SOC Simulator** | `SocSimulator.jsx` (444) | Tab switch (Execute vs History), Action selector, Target & Analyst inputs, Run Simulated Playbook button, Console output log | `POST /api/playbooks/simulate`, `GET /api/playbooks/history` | Run simulated containment playbook, verify `[SIMULATION]` audit & history |
| 12 | **Playbooks Modal** | `PlaybooksModal.jsx` (413) | Step selector, Target input, Execute Simulation button, History tab, Simulation console log | `POST /api/playbooks/simulate`, `GET /api/playbooks/history` | Open from AlertDetailModal/Navbar, execute simulation, inspect history |
| 13 | **Log Upload Modal** | `LogUploadModal.jsx` (328) | Drag-and-drop / file picker (`.csv`, `.json`), Append vs Replace mode selector, Upload & Correlate submission, Result/error summary | `POST /api/upload` | Upload synthetic JSON/CSV in both modes, verify ingestion stats |
| 14 | **Export Modal** | `ExportModal.jsx` (526) | Scope selector (All vs specific Alert), Date/Time/Timezone preferences, Server PDF download, CSV download, JSON download, Client-side jsPDF fallback | `GET /api/reports/pdf`, `GET /api/reports/pdf/{id}`, `GET /api/reports/csv`, `GET /api/reports/json` | Download PDF/CSV/JSON and verify valid non-empty outputs |
| 15 | **Incident Graph Modal** | `IncidentGraphModal.jsx` (487) | Modal Recharts correlation scatter plot, Toggle Details, Inspect Event jump, PDF export | `GET /api/alerts/{id}` | Open from AlertsList, inspect point, jump to Evidence Inspector |

---

## 4. Protected Files (Do Not Modify Without Approval)

Per Sections 2, 7, and 11, all backend, detection, database, dataset, and release-doc files are **protected**:
- `backend/database.py`, `backend/detector.py`, `backend/normalizer.py`, `backend/prioritizer.py`, `backend/rule_engine.py`, `backend/mitre.py`, `backend/mitre_stix.py`, `backend/graph_builder.py`, `backend/exporter.py`, `backend/report_validator.py`, `backend/models.py`, `backend/sample_data.py`, `backend/main.py`
- `backend/rules/default_rules.yaml`, `backend/requirements.txt`
- `backend/eventlens.db` (local SQLite DB) and all `datasets/*`
- All `backend/test_*.py` and `backend/run_*.py` files
- Existing `README.md` and `TRACEX_*.md` / `TRACE_X_*.md` release docs

*(Note: If Vercel deployment compatibility requires configuring `VITE_API_BASE_URL` in `frontend/src/api/client.js` and adding `frontend/vercel.json`, those are strictly frontend/deployment files. Backend CORS `ALLOWED_ORIGINS` is already configurable via environment variables in `backend/main.py:51-58` without any Python edits!)*

---

## 5. Git & Deployment Readiness Audit

- **Git State (`v5` workspace):** Branch `clean-v5` (`68fe128`), clean working tree (`git status --short` empty). Remote `dk -> https://github.com/deekshithkumar257-cloud/Trace-x.git`.
- **`.gitignore`:** Properly excludes `node_modules/`, `dist/`, `__pycache__/`, `.pytest_cache/`, `.env*`, `backend/eventlens.db`, `datasets/enterprise-attack-official.json`, and `output/trace_x_test_30mb.csv`.
- **Current Deployment Gaps Identified:**
  1. `frontend/src/api/client.js:1` sets `const API_BASE = '/api';` — works locally via Vite proxy (`vite.config.js`), but on **Vercel** needs `import.meta.env.VITE_API_BASE_URL` support (`${VITE_API_BASE_URL}/api` when configured, falling back to `'/api'` locally).
  2. No `vercel.json` / `frontend/vercel.json` exists yet (needed for Vercel build/output/SPA settings).
  3. **Backend & SQLite Hosting:** Vercel Serverless Functions are ephemeral and unsuitable for stateful `backend/eventlens.db` writes, multi-step `uvicorn` lifespan STIX ingestion (55 MB JSON), and heavy ReportLab jobs. Production hosting requires an external persistent ASGI container host (e.g., Render / Railway / Fly.io with a mounted persistent disk for `TRACEX_DB_PATH` and `ALLOWED_ORIGINS` pointing to the Vercel origin).

---

## 6. Baseline Test Results (Executed Before Any UI Changes)

| Check | Command | Observed Result |
|---|---|---|
| **Backend Pytest Suite** | `python -m pytest backend/ --ignore=backend/test_backend.py -q --tb=short` | **PASS — `129 passed in 42.81s`** |
| **Frontend Production Build** | `cd frontend ; npm.cmd run build` | **PASS — `vite v5.4.21`, `3120` modules transformed, built in `12.75s`** (`dist/assets/index-C6_OKmYY.js` `753.30 kB`) |
| **Unfiltered `pytest backend/` note** | `backend/test_backend.py` | Known issue previously found in `v5` (fixed in `TraceX-GitHub-Test`; untouched in `v5` per protected-file policy) |
