# TraceX — UI & Zero-Regression Verification Report

**Verification Date:** 2026-11-29  
**Final Browser Audit Timestamp (UTC):** `2026-11-29T08:40:16Z`  
**Local Scope Result:** Zero functional regressions detected across `129` backend tests (`--ignore=backend/test_backend.py`), `15/15` demo acceptance checks, `20/20` pilot acceptance checks, Vite production build, and live headless Chrome Selenium E2E (`9/9` views, `5/5` modals, `4/4` responsive viewports, `0` console/network errors). Cloud deployment remains **NOT TESTED** online.

---

## 1. Automated & Build Checks Executed After Final UI Edits

| Suite / Check | Exact Command | Outcome | Evidence |
|---|---|---|---|
| **Backend Pytest Suite** | `python -m pytest backend/ --ignore=backend/test_backend.py -v --tb=short` | **PASS — `129 passed in 36.42s`** | `0` failures, `0` skipped (`test_backend.py` excluded; untouched in `v5` per policy) |
| **Demo Acceptance Suite** | `python backend/run_demo_acceptance.py` | **PASS — `15/15` PASSED** | Canonical ingestion, correlation, traceback, PDF, CSV, simulation |
| **Pilot Acceptance Suite** | `python backend/run_acceptance_pilot.py` | **PASS — `20/20` PASSED (`3.92s`)** | Scenarios A–K, rollback, idempotency, backup/restore, exports |
| **Frontend Production Build** | `cd frontend ; npm.cmd run build` | **PASS — Built in `9.36s`** | `vite v5.4.21`, `3,120` modules transformed, zero build errors |

---

## 2. Discrepancy Investigation & Resolution

An earlier package copy of `selenium_ui_audit_output.json` (from intermediate run `task-3496`) showed `dashboard.pass = false` and `mitre_matrix.pass = false`, contradicting the Markdown reports after `task-3518`:
1. **`dashboard.pass = false` (Root Cause):** The earlier Selenium check used a case-sensitive check for `"Total Records"`, whereas the Obsidian & Chrome KPI card styling (`uppercase`) rendered `"TOTAL RECORDS"` in `body.text`.
2. **`mitre_matrix.pass = false` (Root Cause):** The earlier check waited a fixed `1.0s` before inspecting the page, which elapsed before the `26,699`-object `/api/mitre/coverage` payload finished loading `"867"` techniques into the DOM.
3. **Stale Artifact Packaging (Root Cause):** After fixing the `MitreMatrix.jsx` 4-column layout (`lg:grid-cols-4`) and updating the script in `task-3518`, `selenium_ui_audit_output.json` in `TRACEX_VERIFICATION_PACKAGE/` had not been overwritten by the final run.

**Resolution:** Re-ran the complete Selenium audit against the unchanged final application at `2026-11-29T08:40:16Z`, directly regenerating `TRACEX_VERIFICATION_PACKAGE/selenium_ui_audit_output.json` and all `16` screenshots (`01_dashboard.png`–`12_responsive_tablet.png`). All checks now match `selenium_ui_audit_output.json` 1:1.

---

## 3. Live Browser E2E & Responsive Audit (Headless Chrome via Selenium)

Tested against live `vite` (`http://127.0.0.1:5173/`) + `uvicorn` (`http://127.0.0.1:8000`) (`executed_at_utc: 2026-11-29T08:40:16Z`):

| Area Tested | Result | Observed Evidence in `selenium_ui_audit_output.json` |
|---|---|---|
| **1. Dashboard (`1440x900`)** | **PASS** | `recharts_count: 2`, `suspicious_table_rows: 6`, KPI headings rendered (`01_dashboard.png`) |
| **2. Log Explorer** | **PASS** | `scatter_chart_rendered: true`, `table_rows_unfiltered: 16`, `table_rows_filtered: 5` via filter (`02_log_explorer.png`) |
| **3. Correlated Alerts** | **PASS** | `severity_filter_works: true`, `ALT-*` alert cards loaded (`03_correlated_alerts.png`) |
| **4. Investigation Timeline** | **PASS** | `has_incident_markers: true`, chronological clusters & alert selector (`04_timeline.png`) |
| **5. Traceback & Entity Graph** | **PASS** | `relationship_nodes: 9`, `relationship_edges: 8`, `entity_nodes: 24`, `entity_edges: 49`, `edge_legend_present: true`, `node_click_inspected: true` (`05_traceback.png`, `05b_traceback_entity_graph.png`) |
| **6. Evidence Inspector** | **PASS** | `raw_terminal_present: true`, `severity_explanation_toggled: true` (`06_evidence_inspector.png`) |
| **7. MITRE ATT&CK Matrix** | **PASS** | `v20.1` (`867` techniques / `708` DET / `1,773` AN / `109` DC) loaded; `t1110_search_verified: true` (`07_mitre_matrix.png`) |
| **8. Case Management** | **PASS** | Live cases (`42`) rendered; `new_case_modal_opened: true` (`08_cases.png`) |
| **9. SOC Simulator** | **PASS** | `simulation_executed: true` (`[SIMULATION]` output verified; `09_soc_simulator.png`) |
| **`IncidentGraphModal`** | **PASS** | `opened: true`, `has_recharts_graph: true`, `details_toggled: true`, `closed_cleanly: true` (`03c_incident_graph_modal.png`) |
| **`AlertDetailModal`** | **PASS** | `opened: true`, `priority_breakdown_toggled: true` (`03b_alert_detail_modal.png`) |
| **`PlaybooksModal`** | **PASS** | `opened: true`, `simulated_execution: true`, `history_tab_loaded: true`, `reopened_cleanly: true` (`03d_playbooks_modal.png`) |
| **`LogUploadModal` & `ExportModal`** | **PASS** | `upload_modal.pass: true` (`10_upload_modal.png`), `export_modal.pass: true` (`11_export_modal.png`) |
| **Responsive Viewports (`1440`, `1280`, `768`, `390`)** | **PASS** | `horizontal_overflow: false` on all 4 viewports; `mobile_drawer_opened_and_closed: true` at `390x844` (`12_responsive_tablet.png`) |
| **Console & Network Logs** | **PASS** | `console_severe_count: 0`, `failed_network_count: 0` |
