# 07 — Test Execution Evidence

All commands below were executed on **2026-11-29** in `c:\Users\DEEKSHITH KUMAR\Downloads\Error-404-4 (1)\v5`:

| Test Name | Exact Command | Result | Observed Output Summary |
|---|---|---|---|
| **Baseline Backend Pytest** | `python -m pytest backend/ --ignore=backend/test_backend.py -q --tb=short` | **PASS** | `129 passed in 42.81s` |
| **Post-UI Backend Pytest** | `python -m pytest backend/ --ignore=backend/test_backend.py -v --tb=short` | **PASS** | `129 passed in 36.42s` (`0` failed, `0` skipped; `test_backend.py` excluded) |
| **Demo Acceptance Suite** | `python backend/run_demo_acceptance.py` | **PASS** | `DEMO READINESS RESULT: READY` (`Passed: 15/15`) |
| **Pilot Acceptance Suite** | `python backend/run_acceptance_pilot.py` | **PASS** | `Total Tests Run: 20 \| Passed: 20 \| Failed: 0` (`3.92s`) |
| **Frontend Production Build** | `cd frontend ; npm.cmd run build` | **PASS** | `vite v5.4.21`, `3120` modules transformed, built in `9.36s` |
| **Final Headless Chrome Selenium Audit** | `python .../selenium_full_ui_audit.py` against `:5173` + `:8000` (`2026-11-29T08:40:16Z`) | **PASS** | `9/9` views, `5/5` modals (`IncidentGraphModal`, `AlertDetailModal`, `PlaybooksModal`, `LogUploadModal`, `ExportModal`), `4/4` viewports (`horizontal_overflow: false`), `24` Entity / `9` Relationship React Flow nodes, `0` console errors, `0` failed requests (`selenium_ui_audit_output.json`) |
| **Live Cloud Deploy (Vercel / Render)** | — | **NOT TESTED** | Local config & build verified; live cloud environment requires user approval & provisioning |
