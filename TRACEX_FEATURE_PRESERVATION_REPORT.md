# TRACEX — Feature Preservation Report

**Date:** 2026-11-29  
**Comparison Baseline:** `TRACEX_BASELINE_FEATURE_INVENTORY.md`

---

## 1. Preservation Verification Matrix

| # | Baseline Feature | Status After Redesign | Verification Evidence |
|---|---|---|---|
| 1 | **Application Shell & Global Actions** (`Navbar`, `Sidebar`, `App`) | **PRESERVED + ENHANCED** | White sidebar + top header with all original tabs/actions (`Upload Logs`, `Export`, `Load Demo`, `Clear Data`) plus new `Metrics`, `Alerts`, `Incidents`, `Reports`, `Settings` backed by real endpoints; SPA URL sync added |
| 2 | **SOC Overview Dashboard** (`Dashboard.jsx`) | **PRESERVED + ENHANCED** | All KPIs, empty-state onboarding, Category BarChart, Severity Donut, and Recent Security Events preserved with real backend data; added Security Activity Timeline, Recent Investigations, System Health, and Recent Cases |
| 3 | **Log Explorer** (`IncidentScatterPlot.jsx`) | **PRESERVED** | Scatter Plot, Event Volume Histogram, Log Table, Category/Min Severity/Search filters, sorting, pagination, row expansion, JSON copy, and Evidence Inspector click-through verified (`16` table rows rendered in browser QA) |
| 4 | **Correlated Alerts & Inline Flowchart** (`AlertsList.jsx`, `AlertDetailModal.jsx`, `IncidentGraphModal.jsx`) | **PRESERVED + ENHANCED** | Severity/Search filters, 24/page pagination, 7-part correlation breakdown, Alert Detail Modal workflow save, Incident Graph Modal, Case creation, PDF export, inline Flowchart, plus new `Incident Detail` workspace link |
| 5 | **Incident Detail Screen** (`IncidentDetailView.jsx`) | **NEW (BUILT ON REAL APIs)** | OpenObserve-inspired header, Back/Acknowledge/Resolve/Edit actions, 7 functional tabs (`Overview`, `Incident Analysis`, `Alert Graph`, `Alert Triggers`, `Logs`, `Metrics`, `Traces`), 5 KPI cards, 3-column layout, Alert Activity chart, Entity Dimensions, Related Alerts, Supporting Evidence |
| 6 | **Investigation Timeline** (`EventTimeline.jsx`) | **PRESERVED** | Chronological diamond ruler, cluster navigation, filters, technical details, raw log copy, and Evidence Inspector jump verified |
| 7 | **Traceback & Entity Graph** (`TracebackGraph.jsx`) | **PRESERVED** | React Flow canvas (`9` Relationship nodes rendered in browser QA), Observed/Correlated/Inferred semantics, Entity Graph, Evidence side panel, zoom/fitView, PDF export preserved on Light White canvas |
| 8 | **Evidence Inspector** (`EvidenceInspector.jsx`) | **PRESERVED** | Normalized Event Schema side-by-side with Light White Raw Log Terminal (`rgb(255, 255, 255)` verified in browser QA), Copy button, score explanation, custody badge, and Return to Incident Detail |
| 9 | **MITRE ATT&CK Matrix** (`MitreMatrix.jsx`) | **PRESERVED** | STIX v20.1 (`867` techniques, `708` DET, `1773` AN, `109` DC), 5 coverage states, filters (`T1110` verified in browser QA), STIX import modal, Navigator JSON export preserved |
| 10 | **Case Management** (`CaseManagement.jsx`) | **PRESERVED** | Case list (`42` cases in DB), New Case modal, status dropdown, analyst notes, linked alerts, SHA-256 hash-chained audit trail preserved |
| 11 | **SOC Simulator & Playbooks** (`SocSimulator.jsx`, `PlaybooksModal.jsx`) | **PRESERVED** | All 5 containment simulations (`revoke_tokens`, `quarantine_host`, `force_password_reset`, `block_ip`, `snapshot_memory`), light execution console, `[SIMULATION]` audit history verified in browser QA |
| 12 | **Log Upload & Exports** (`LogUploadModal.jsx`, `ExportModal.jsx`, `ReportsView.jsx`) | **PRESERVED + ENHANCED** | Drag-and-drop CSV/JSON upload, Append/Replace modes, PDF/CSV/JSON exports, ReportLab + jsPDF fallback, and `/api/reports/validate` integrity check preserved |
| 13 | **Backend Logic, Schemas & Datasets** | **100% UNCHANGED** | Zero edits made to `backend/*.py`, `backend/rules/*`, `datasets/*`, or `backend/eventlens.db` |
