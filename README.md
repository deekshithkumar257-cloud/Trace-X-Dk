# TraceX — Enterprise Cybersecurity Incident Correlation & Investigation Platform

> **Tagline:** *"TraceX — Evidence First. Human Guided. Defensive by Design."*

TraceX is a defensive Security Operations Center (SOC) intelligence, incident correlation, and forensic traceback platform. It ingests multi-source authentication, host process, and network telemetry, correlates related events into explainable incident workspaces, maps evidence to versioned MITRE ATT&CK STIX 2.1 objects, and provides an interactive React Flow traceback graph with strict separation between observed telemetry, correlated leads, and analyst inference.

---

## Core Design Principles

1. **Light Enterprise SOC Workspace:** Clean White (`#FFFFFF`) and Platinum Silver (`#F4F6F8`) interface with Chrome Silver (`#C7CDD3`) borders, Slate dark-grey typography (`#46515C`), Crimson Red (`#E51B36`) priority indicators, and Cyber Green (`#16A34A`) operational health and evidence integrity accents.
2. **Preserve Raw Telemetry Verbatim:** Every normalized event retains its original `raw_log` string in SQLite (`events.raw_log`) for side-by-side inspection in the Forensic Evidence Inspector.
3. **Epistemic Modesty:** Correlation scores, severity ratings, and priority tiers (`P1`–`P4`) generate **investigative hypotheses**, never absolute proof of malicious intent.
4. **Defensive Sandbox Simulation:** All containment playbooks (`revoke_tokens`, `quarantine_host`, `force_password_reset`, `block_ip`, `snapshot_memory`) run in isolated simulation mode with audit history logging and zero live infrastructure modifications.

---

## Architecture & Technology Stack

| Layer | Technologies | Notes |
|---|---|---|
| **Frontend** | React `18.3`, Vite `5.4`, Tailwind CSS `3.4`, Lucide React | Light SOC design system (`SocPrimitives.jsx`), SPA routing |
| **Visualizations** | Recharts `2.13`, React Flow `11.11` | Activity timelines, scatter plots, severity donuts, entity & relationship traceback graphs |
| **Backend API** | Python `3.11+`, FastAPI `0.115`, Uvicorn `0.31`, Pydantic `2.9` | REST API under `/api/*` with configurable `ALLOWED_ORIGINS` CORS |
| **Persistence** | SQLite (`backend/eventlens.db`, overridable via `TRACEX_DB_PATH`) | Events, correlated alerts, cases, SHA-256 hash-chained audit logs, YAML rules, STIX 2.1 cache |
| **Reporting** | ReportLab `4.2.5` (server PDF) + jsPDF `2.5` (client fallback) | Integrity-validated PDF dossiers, formula-safe CSV, structured JSON |

---

## Key Capabilities & Views

- **Dashboard (`/`)**: 5-metric SOC KPI bar (`Total Events Analysed`, `Total Alerts`, `Correlated Alerts`, `Open Investigations`, `Critical Alerts`), Security Activity Timeline, Event-Source Distribution, Alert Severity Distribution, Recent Investigations, System Health, and Recent Security Events.
- **Incident Detail Workspace (`/incidents`)**: Dedicated OpenObserve-inspired investigation workspace featuring Back navigation, Acknowledge/Resolve/Edit actions, 7 live tabs (`Overview`, `Incident Analysis`, `Alert Graph`, `Alert Triggers`, `Logs`, `Metrics`, `Traces`), 5 incident KPI cards, 3-column layout (`Incident Timeline` | `Incident Details` | `Investigation Management`), Alert Activity chart, Entity Dimensions, Related Alerts, and Supporting Evidence.
- **Log Explorer (`/logs`)**: Recharts Scatter Plot, Event Volume Histogram, and sortable/paginated Log Table with category, minimum-severity, and search filters plus expandable raw JSON inspection.
- **Metrics (`/metrics`)**: Ingestion volume, severity distribution histogram, event velocity, and live detection rule diagnostics.
- **Alerts (`/alerts`) & Correlated Alerts (`/correlated-alerts`)**: Filterable alerts queue and multi-event correlation cards with separated Severity, Confidence, and Priority scores, inline chronological flowchart, and Incident Graph modal.
- **Investigation Timeline (`/timeline`)**: Chronological clustered event ruler with keyboard navigation (`←`/`→`), impact context, and predecessor/successor time deltas.
- **Traceback (`/traceback`)**: Signature React Flow forensic canvas (`Key Attack Stages`, `Relationship Graph`, `Entity Graph`, `Evidence Investigation`, `Interactive Timeline`, `Investigation Summary`) distinguishing **Observed**, **Correlated**, and **Inferred** relationships.
- **Evidence Inspector (`/inspector`)**: Side-by-side Normalized Event Schema and verbatim Raw Log stream with chain-of-custody indicators.
- **MITRE ATT&CK (`/mitre`)**: Versioned STIX 2.1 matrix (`Technique → DET → AN → DC`) with 5 coverage states, STIX bundle import, and ATT&CK Navigator layer export.
- **Case Management (`/cases`)**: Case lifecycle tracking, linked alerts, analyst notes, and SHA-256 hash-chained audit logs.
- **SOC Simulator (`/simulator`)**: Safe sandboxed containment action testing and execution audit history.
- **Reports (`/reports`) & Settings (`/settings`)**: PDF/CSV/JSON report generation, integrity checks, live backend health/readiness probes, YAML rule toggling, and correlation re-runs.

---

## Local Development Setup

### Prerequisites
- **Node.js** `18+`
- **Python** `3.11+`

### 1. Install Dependencies
```powershell
# Backend
pip install -r backend/requirements.txt

# Frontend
cd frontend
npm install
```

### 2. Run Locally (Two Terminals)
```powershell
# Terminal 1: FastAPI Backend (http://127.0.0.1:8000)
cd backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000

# Terminal 2: Vite Frontend Dev Server (http://127.0.0.1:5173)
cd frontend
npm run dev -- --host 127.0.0.1 --port 5173
```
Or use the provided Windows batch scripts (`start_backend.bat`, `start_frontend.bat`, `start_eventlens.bat`).

### 3. Production Frontend Build
```powershell
cd frontend
npm run build
```
Output is generated in `frontend/dist/`.

---

## Environment Variables

### Frontend (`frontend/.env.example`)
| Variable | Default | Description |
|---|---|---|
| `VITE_API_BASE_URL` | *(blank — uses Vite `/api` proxy locally)* | Production backend origin without trailing slash (e.g., `https://tracex-backend.onrender.com`) |
| `VITE_BACKEND_PORT` | `8000` | Local Vite dev proxy target port |
| `VITE_PORT` | `5173` | Local Vite dev server port |

### Backend (`backend/.env.example`)
| Variable | Default | Description |
|---|---|---|
| `ALLOWED_ORIGINS` | `http://localhost:5174,http://127.0.0.1:5174,http://localhost:5173,http://127.0.0.1:5173` | Comma-separated CORS origins (must include your Vercel URL in production) |
| `TRACEX_DB_PATH` | `backend/eventlens.db` | Optional SQLite database file path override |

---

## Deployment Architecture (Vercel + Persistent Backend)

TraceX separates frontend static hosting from stateful backend/SQLite processing:

1. **Frontend on Vercel:** Deploy the `frontend/` directory (`framework: vite`, `outputDirectory: dist`, SPA rewrite rules configured in `frontend/vercel.json`). Set `VITE_API_BASE_URL` in Vercel Project Environment Variables to your hosted FastAPI origin.
2. **Backend Hosting (External Persistent ASGI Host):** Because the FastAPI backend manages a stateful SQLite database (`eventlens.db`), loads a large STIX 2.1 dataset during startup lifespan, and runs ReportLab PDF generation, deploy `backend/` on a persistent container/VM host (e.g., Render, Railway, Fly.io, or Docker) with a mounted persistent disk for `TRACEX_DB_PATH` (or migrate to managed PostgreSQL for multi-instance horizontal scaling).
3. **CORS Configuration:** Set `ALLOWED_ORIGINS` on the backend host to the deployed Vercel domain (`https://<your-app>.vercel.app`).

---

## Testing

```powershell
# Backend regression suites (125 tests)
python -m pytest backend/test_soc_mitre_upgrade.py backend/test_audit_regressions.py backend/test_demo_regression.py backend/test_verification_integration.py backend/test_comprehensive_engineering.py backend/test_mitre_full_import.py backend/test_report_integrity.py backend/test_suite.py -q --tb=short

# Frontend production build
cd frontend
npm run build
```
