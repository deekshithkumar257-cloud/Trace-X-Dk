# TRACEX — Baseline Feature Inventory

**Audit Date:** 2026-11-29  
**Workspace:** `c:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\V6.2`  
**Git Branch:** `clean-v5` (tracking `dk/clean-v5`)  
**Audit Scope:** Complete read-only inspection of frontend routes/tabs, components, API integrations, backend endpoints, SQLite tables, exports, uploads, and baseline test execution prior to Light SOC UI redesign.

---

## 1. Technical Architecture Baseline

| Layer | Technology / Dependency | Verified Version / Configuration |
|---|---|---|
| Frontend Framework | React (`react`, `react-dom`) | `^18.3.1` |
| Build Tool & Dev Server | Vite (`vite`, `@vitejs/plugin-react`) | `^5.4.9` (built with `5.4.21`); proxy `/api -> http://127.0.0.1:8000` |
| Styling | Tailwind CSS, PostCSS, Autoprefixer, `clsx`, `tailwind-merge` | `^3.4.14`, `^2.1.1`, `^2.5.4` |
| Icons | `lucide-react` | `^0.453.0` |
| Graph Canvas | `reactflow` | `^11.11.4` |
| Charts | `recharts` | `^2.13.0` |
| Client PDF Fallback | `jspdf`, `jspdf-autotable` | `^2.5.1`, `^3.8.2` |
| Backend API | FastAPI, Uvicorn, Pydantic, PyYAML, python-multipart | `0.115.0`, `0.31.0`, `2.9.2` |
| PDF Generator | ReportLab | `4.2.5` |
| Database | SQLite (`backend/eventlens.db`, overridable via `TRACEX_DB_PATH`) | Currently 16 events, 5 alerts, 42 cases |

### SQLite Tables (`backend/database.py`)
- `events` (normalized telemetry + verbatim `raw_log` + `metadata_json`)
- `alerts` (correlated alerts with `severity`, `severity_score`, `confidence`, `confidence_score`, `priority`, `priority_score`, `priority_breakdown_json`, `mitre_mappings_json`, `status`, `assigned_to`, `case_id`)
- `alert_events` (many-to-many evidence links)
- `cases`, `case_notes`, `case_audit_logs` (with SHA-256 hash chaining)
- `alert_notes`, `alert_audit_logs` (with SHA-256 hash chaining)
- `playbook_executions` (simulated response audit log)
- `detection_rules` (declarative/Sigma-subset YAML rules)
- `mitre_stix_versions`, `mitre_stix_objects` (versioned STIX 2.1 ATT&CK repository)

---

## 2. Baseline Feature Inventory

| # | Feature Name | Existing Route / Tab | Relevant Component(s) | Backend Endpoint(s) | User Interactions | Baseline Working Status | Regression Test Required |
|---|---|---|---|---|---|---|---|
| 1 | **Application Shell & Global Actions** | State-driven SPA shell (`activeTab` in `App.jsx`) | `App.jsx`, `Navbar.jsx`, `Sidebar.jsx` | `GET /api/stats`, `GET /api/events?limit=1000`, `GET /api/alerts`, `GET /api/cases`, `POST /api/load-sample/canonical`, `POST /api/reset-demo`, `POST /api/clear` | Switch tabs, collapse sidebar, toggle mobile drawer, open Upload/Export/Playbooks modals, Load Demo Data, Clear Data, Retry Connection on API error | **Working** (currently uses dark `#17191D` Obsidian navbar/sidebar from prior uncommitted changes) | Verify all navigation items, modal triggers, Load Demo, Clear Data, responsive drawer, zero console errors |
| 2 | **SOC Overview Dashboard** | `dashboard` | `Dashboard.jsx` | `GET /api/stats`, `GET /api/events`, `GET /api/alerts`, `POST /api/load-sample/{scenario}` | View 4 KPI cards, click KPI cards to jump to Log Explorer/Alerts, view empty-state Upload/Demo onboarding, inspect Recharts Category Bar & Severity Donut (hover/click slice), click Suspicious Activity row to inspect | **Working** (header of suspicious table uses `#17191D` dark bar) | Verify real counts from `/api/stats`, empty vs populated states, Recharts rendering, click-through to Evidence Inspector |
| 3 | **Log Explorer (Scatter, Volume, Table)** | `scatter` | `IncidentScatterPlot.jsx` | `GET /api/events` (and `GET /api/events/scatter` available) | Toggle Scatter Plot / Event Volume / Log Table, filter by category (`ALL`/`AUTHENTICATION`/`SYSTEM`/`NETWORK`), adjust Min Severity slider, search query, reset filters, sort columns, paginate, expand table row, copy Event ID, click scatter point/row to open Evidence Inspector | **Working** | Verify Scatter/Histogram/Table switching, category/severity/search filters, sorting, pagination, row expansion, Inspector click-through |
| 4 | **Correlated Alerts & Inline Incident Investigation** | `alerts` | `AlertsList.jsx`, `AlertDetailModal.jsx`, `IncidentGraphModal.jsx` | `GET /api/alerts`, `GET /api/alerts/{id}`, `PUT /api/alerts/{id}/workflow`, `GET /api/alerts/{id}/entity-graph`, `GET /api/alerts/{id}/related`, `POST /api/cases`, `GET /api/reports/pdf/{id}` | Filter by severity, search alerts, paginate, expand 7-part correlation details, open Alert Detail Modal, update workflow status/assignee/notes, open Incident Graph Modal, jump to Traceback, create Case, download PDF, click "Investigate Incident" for chronological flowchart & node inspector | **Working** | Verify filtering, card expansion, AlertDetailModal workflow save, IncidentGraphModal open/details/close, Incident Detail workspace, Case creation, PDF link |
| 5 | **Investigation Timeline** | `timeline` | `EventTimeline.jsx` | `GET /api/alerts/{id}` + `events` / `alerts` | Select alert scope, filter by category/severity/search, navigate clusters and within-cluster events, toggle technical details, copy raw log, inspect predecessor/successor deltas, jump to Evidence Inspector | **Working** | Verify chronological sorting, cluster navigation, filters, raw log copy, Evidence Inspector jump |
| 6 | **Traceback & Entity Graph** | `traceback` | `TracebackGraph.jsx` | `GET /api/alerts/{id}`, `GET /api/alerts/{id}/entity-graph`, `GET /api/reports/pdf/{id}` | Select incident, switch sub-tabs (`Key Attack Stages`, `Relationship Graph`, `Entity Graph`, etc.), pan/zoom/drag React Flow canvas, click nodes/edges to open Evidence side panel, filter stages/entities, export Traceback PDF, jump to Timeline/Log Explorer/Inspector | **Working** (contains `#17191D` dark raw-log/button surfaces) | Verify React Flow nodes & edges render, Observed/Correlated/Inferred edge legend & semantics, node/edge click inspection, zoom/pan/fitView, PDF export |
| 7 | **Evidence Inspector** | `inspector` | `EvidenceInspector.jsx` | Derived from `events` / `initialEvent` (`GET /api/events/{id}` available) | Search & select event, view Normalized Schema side-by-side with Original Raw Evidence, toggle "Why this score?" explanation, copy raw log, inspect custody badge, return to Alert Flowchart | **Working** (uses `#17191D` dark terminal box for raw log) | Verify normalized fields, light-styled raw log viewer, copy button, score explanation toggle, return-to-alert context |
| 8 | **MITRE ATT&CK STIX Matrix** | `mitre` | `MitreMatrix.jsx` | `GET /api/mitre/versions`, `POST /api/mitre/versions/{ver}/activate`, `POST /api/mitre/import`, `GET /api/mitre/coverage`, `GET /api/mitre/navigator`, `POST /api/alerts/{id}/remap-mitre` | Switch STIX version, import custom STIX 2.1 bundle JSON, download Navigator JSON, click 5 coverage-state summary cards, filter by search/tactic/platform/DC/DET/validation/deprecated, paginate 48/page, inspect DET -> AN -> DC chain | **Working** | Verify STIX version list & coverage load, filters, pagination, technique chain detail, Navigator download URL |
| 9 | **Case Management** | `cases` | `CaseManagement.jsx` | `GET /api/cases`, `GET /api/cases/{id}`, `POST /api/cases`, `PUT /api/cases/{id}`, `POST /api/cases/{id}/notes` | Select case, create new case modal with linked alerts, change case status (`Active`/`In Progress`/`Contained`/`False Positive`/`Resolved`), post analyst note, inspect linked alerts & SHA-256 hash-chained audit trail | **Working** | Verify case list, case detail, status update, note submission, new case modal submission, audit trail update |
| 10 | **SOC Simulator & Playbooks Modal** | `simulator` + modal | `SocSimulator.jsx`, `PlaybooksModal.jsx` | `POST /api/playbooks/simulate`, `GET /api/playbooks/history` | Select containment action (`revoke_tokens`, `quarantine_host`, `force_password_reset`, `block_ip`, `snapshot_memory`), enter target & analyst, execute simulation, inspect `[SIMULATION]` console output, switch to Audit History tab | **Working** (uses `#17191D` dark console box) | Verify simulation dispatch, light-themed execution console output, audit history refresh, PlaybooksModal open/close |
| 11 | **Log Upload & Normalization Modal** | Modal | `LogUploadModal.jsx` | `POST /api/upload` | Drag-and-drop or browse `.csv`/`.json` log files, select Append vs Replace mode when active data exists, submit upload, inspect parsed/inserted/duplicate/timestamp normalization stats | **Working** | Verify file selection validation, Append/Replace mode selection, live upload & correlation update |
| 12 | **Reports & Exports Modal** | `reports` action + Modal | `ExportModal.jsx` | `GET /api/reports/pdf`, `GET /api/reports/pdf/{id}`, `GET /api/reports/csv`, `GET /api/reports/json`, `GET /api/reports/validate` | Select report scope (All vs specific alert), choose Date/Time/Timezone formatting with live preview, download ReportLab PDF (with client jsPDF fallback), CSV, or JSON | **Working** | Verify scope & format controls, live timestamp preview, PDF/CSV/JSON download endpoints |
| 13 | **Backend Rules, Correlation & Health APIs (Unexposed/Partial UI)** | Backend API only (client methods present in `client.js`) | `client.js` (`getHealth`, `getRules`, `validateRule`, `toggleRule`, `rerunCorrelation`) | `GET /api/health`, `GET /api/ready`, `GET /api/rules`, `POST /api/rules/validate`, `POST /api/rules/{id}/toggle`, `POST /api/correlate` | Currently no dedicated Metrics or Settings UI page; `client.js` already defines rule & health methods | **Backend Working; No UI Page Yet** | Verify new Metrics & Settings views bind strictly to these real backend endpoints |

---

## 3. Baseline Automated Test Results (Recorded Before Edits)

1. **Backend Pytest Suite (excluding `test_backend.py`):**
   - Command: `python -m pytest backend/ --ignore=backend/test_backend.py -q --tb=short`
   - Result: **128 passed, 1 failed** in `88.29s`
   - Failure detail: `backend/test_synthetic_scale_precision.py::test_145k_scale_linear_execution` — `AssertionError: Must process 145,011 events in < 2.0s; took 2.35s` (pre-existing performance timing threshold variance).
2. **Backend `test_backend.py`:**
   - Command: `python -m pytest backend/ -q --tb=short`
   - Result: **Collection Error** (`ReportIntegrityError` at import time in `backend/test_backend.py:18`, pre-existing backend test issue documented in prior audit).
3. **Frontend Production Build:**
   - Command: `cd frontend; npm.cmd run build`
   - Result: **PASS** (`vite v5.4.21`, `3120` modules transformed, built cleanly in `51.07s`).

---

## 4. Baseline Deployment & Git State Observations

- `frontend/src/api/client.js` already reads `import.meta.env.VITE_API_BASE_URL` with `'/api'` fallback for local Vite dev proxy.
- `frontend/vercel.json` and `frontend/.env.example` exist.
- `.gitignore` excludes `node_modules/`, `dist/`, `__pycache__/`, `.env*`, `backend/eventlens.db`, and oversized generated artifacts.
- Uncommitted prior UI work on branch `clean-v5` introduced dark `#17191D` ("Obsidian") surfaces across `Navbar.jsx`, `Sidebar.jsx`, `Dashboard.jsx`, `EvidenceInspector.jsx`, `SocSimulator.jsx`, `PlaybooksModal.jsx`, `TracebackGraph.jsx`, and buttons across all components. Those dark surfaces must be completely replaced with the required Light SOC Design System.
