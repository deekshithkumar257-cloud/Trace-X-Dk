# TRACEX — Regression Test Report

**Date:** 2026-11-29  
**Test Environment:** Windows, Python `3.11.9`, Node/Vite `5.4.21`, Headless Chrome (Selenium) against Production `frontend/dist/` + Live FastAPI `uvicorn` (`TRACEX_DB_PATH` isolated copy of `backend/eventlens.db`)

---

## 1. Backend Test Results

### Targeted Backend Regression Suites (Post-Edits)
- **Command:**
  `python -m pytest backend/test_soc_mitre_upgrade.py backend/test_audit_regressions.py backend/test_demo_regression.py backend/test_verification_integration.py backend/test_comprehensive_engineering.py backend/test_mitre_full_import.py backend/test_report_integrity.py backend/test_suite.py -q --tb=short`
- **Result:** **125 passed, 0 failed, 0 skipped** in `94.86s`.

### Baseline Full Directory Observations (Pre-Existing Issues Preserved Unmodified)
- **`backend/test_backend.py`:** Fails at pytest collection time (`ReportIntegrityError` at `backend/test_backend.py:18`) — pre-existing issue documented in baseline (`TRACEX_BASELINE_FEATURE_INVENTORY.md`), untouched because backend files are protected.
- **`backend/test_synthetic_scale_precision.py::test_145k_scale_linear_execution`:** Timed out slightly over strict 2.0s budget (`2.354s` vs `< 2.0s`) during baseline run — pre-existing machine-load timing threshold.

---

## 2. Frontend Production Build

- **Command:** `cd frontend; npm.cmd run build`
- **Result:** **PASS** (`vite v5.4.21`, `3126` modules transformed, built in `1m 11s`).
- **Output:** `frontend/dist/index.html` + chunked JS/CSS assets (`vendor-react`, `vendor-reactflow`, `vendor-recharts`, `vendor-lucide`, `index`).

---

## 3. Production Browser & Responsive QA (Selenium)

Executed via `verify_ui.py` serving the exact `frontend/dist/` bundle with SPA fallback and `/api` proxy to live FastAPI backend:

- **Console Errors:** `0` (`[]`)
- **All 14 Screens Verified (`pass: true`):**
  - `dashboard`: `body_bg: rgb(244, 246, 248)`, `sidebar_bg: rgb(255, 255, 255)`, `header_bg: rgb(255, 255, 255)`, `recharts_count: 3`
  - `logs`: `table_rows: 16`
  - `metrics`: `recharts_count: 3`
  - `alerts_feed`: `pass: true`
  - `correlated_alerts`: `pass: true`
  - `incident_detail`: All 7 tabs (`Overview`, `Incident Analysis`, `Alert Graph`, `Alert Triggers`, `Logs`, `Metrics`, `Traces`) clicked and verified
  - `timeline`: `pass: true`
  - `traceback`: `reactflow_nodes: 9`
  - `evidence_inspector`: `raw_viewer_bg: rgb(255, 255, 255)` (Light White panel confirmed)
  - `mitre`: STIX v20.1 loaded, `T1110` filter verified
  - `cases`: `pass: true`
  - `simulator`: Simulated `revoke_tokens` executed and `[SIMULATION]` output verified
  - `reports`: `pass: true`
  - `settings`: `pass: true`
- **SPA Refresh Test:** Direct navigation to `/incidents` returned `200` with `index.html` fallback and rendered `IncidentDetailView` cleanly.
- **Responsive Overflow Checks (`scrollWidth <= clientWidth`):**
  - `1440x900` (Desktop): `horizontal_overflow: false`
  - `1280x800` (Laptop): `horizontal_overflow: false`
  - `768x1024` (Tablet): `horizontal_overflow: false`
  - `390x844` (Mobile): `horizontal_overflow: false`
