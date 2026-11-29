# 08 — Remaining Issues & Required Decisions

1. **Uncommitted Local Changes (REQUIRES APPROVAL):**
   - `21` modified frontend files + new `frontend/vercel.json`, `frontend/.env.example`, and verification/design reports are present locally on `clean-v5` and have **not** been committed or pushed per user rules.
2. **Online Cloud Deployment (`NOT TESTED` / REQUIRES APPROVAL):**
   - Frontend is configured for Vercel (`Root Directory: frontend`, `VITE_API_BASE_URL` pointing to external backend).
   - FastAPI backend + SQLite require an external persistent ASGI host (Render / Railway / Fly.io with mounted disk for `TRACEX_DB_PATH`), as Vercel Serverless Functions do not support persistent SQLite writes.
   - Live cross-origin CORS and production bundle serving against a remote URL remain **NOT TESTED** until external hosting is provisioned.
3. **`backend/test_backend.py` Unfiltered Pytest Collection in `v5` (`KNOWN / UNTOUCHED PER POLICY`):**
   - Because `backend/` files were kept untouched during this UI-only task, `backend/test_backend.py` in `v5` still executes top-level code unless ignored (`--ignore=backend/test_backend.py`); note that this fix was already implemented in the separate `TraceX-GitHub-Test` clone.
4. **Partial UI Submission Coverage in Selenium (`PARTIAL` in Feature Matrix):**
   - Modal opening and interactive state transitions were tested in Selenium for `AlertDetailModal`, `CaseManagement`, `LogUploadModal`, and `ExportModal`, while full browser form submissions / file-upload drops / file-download clicks were not triggered inside Selenium (their backend endpoints and persistence paths are covered by the `129` backend pytest cases and acceptance suites).
5. **Resolved Audit Artifact Discrepancy (CLOSED):**
   - Earlier stale `selenium_ui_audit_output.json` values (`dashboard.pass: false`, `mitre_matrix.pass: false`) were caused by a pre-fix intermediate run (`task-3496`) not being overwritten after subsequent fixes. Re-running `selenium_full_ui_audit.py` at `2026-11-29T08:40:16Z` regenerated `selenium_ui_audit_output.json` and all `16` screenshots so every check agrees 100%.
