# 04 — Frontend Build and Browser Tests

- **Dependency Manifest:** `frontend/package.json` (`react` `^18.3.1`, `vite` `^5.4.9`, `reactflow` `^11.11.4`, `recharts` `^2.13.0`, `tailwindcss` `^3.4.14`, `lucide-react` `^0.453.0`, `jspdf` `^2.5.1`).
- **Production Build (`cd frontend ; npm.cmd run build`):**
  - **Result:** **PASS** in `9.36s` (`vite v5.4.21`, `3,120` modules transformed; `dist/assets/index-D7pUSW5P.js` `756.59 kB`, `dist/assets/index-CeeRJCLE.css` `56.38 kB`).
- **Final Headless Chrome Browser Audit (`selenium_full_ui_audit.py` on `http://127.0.0.1:5173/`, `executed_at_utc: 2026-11-29T08:40:16Z`):**
  - **Audit Output Artifact:** `selenium_ui_audit_output.json` (regenerated directly from the final run).
  - **Desktop Views Verified (`9/9` PASS):**
    1. `dashboard`: `recharts_count: 2`, `suspicious_table_rows: 6` (`pass: true`)
    2. `log_explorer`: `scatter_chart_rendered: true`, `table_rows_unfiltered: 16`, `table_rows_filtered: 5` (`pass: true`)
    3. `correlated_alerts`: `severity_filter_works: true` (`pass: true`)
    4. `timeline`: `has_incident_markers: true` (`pass: true`)
    5. `traceback`: `relationship_nodes: 9`, `relationship_edges: 8`, `entity_nodes: 24`, `entity_edges: 49`, `edge_legend_present: true`, `node_click_inspected: true` (`pass: true`)
    6. `evidence_inspector`: `raw_terminal_present: true`, `severity_explanation_toggled: true` (`pass: true`)
    7. `mitre_matrix`: `v20.1` (`867`/`708`/`1773`/`109`) loaded, `t1110_search_verified: true` (`pass: true`)
    8. `case_management`: `new_case_modal_opened: true` (`pass: true`)
    9. `soc_simulator`: `simulation_executed: true` (`pass: true`)
  - **Modals Verified (`5/5` PASS):**
    1. `incident_graph_modal`: `opened: true`, `has_recharts_graph: true`, `details_toggled: true`, `closed_cleanly: true`
    2. `alert_detail_modal`: `opened: true`, `priority_breakdown_toggled: true`
    3. `playbooks_modal`: `opened: true`, `simulated_execution: true`, `history_tab_loaded: true`, `reopened_cleanly: true`
    4. `upload_modal`: `pass: true`
    5. `export_modal`: `pass: true`
  - **Responsive Viewports Verified (`4/4` PASS):** `1440x900`, `1280x720`, `768x1024`, `390x844` (`horizontal_overflow: false` on all; `mobile_drawer_opened_and_closed: true` on `390x844`).
  - **Console & Network Errors:** `console_severe_count: 0`, `failed_network_count: 0`.
- **Screenshots Included (`screenshots/`):** `16` real captures from the `2026-11-29T08:40:16Z` run (`01_dashboard.png`, `02_log_explorer.png`, `03_correlated_alerts.png`, `03b_alert_detail_modal.png`, `03c_incident_graph_modal.png`, `03d_playbooks_modal.png`, `04_timeline.png`, `05_traceback.png`, `05b_traceback_entity_graph.png`, `06_evidence_inspector.png`, `07_mitre_matrix.png`, `08_cases.png`, `09_soc_simulator.png`, `10_upload_modal.png`, `11_export_modal.png`, `12_responsive_tablet.png`).
