# TraceX — GitHub, Vercel & Production Deployment Readiness Report

**Date:** 2026-11-29  
**Git Branch & Commit Base:** `clean-v5` (`68fe128`)  

---

## 1. Deployment Status Overview

| Component | Status | Notes |
|---|---|---|
| **GitHub Repository (`clean-v5`)** | **READY / VERIFIED** | Tracked clean history (`8.58 MB` on `clean-v5`), `.gitignore` excludes DBs, `node_modules`, `dist`, `.env*`, oversized fixtures |
| **Vercel Frontend Hosting** | **READY (Configured, Not Deployed Online)** | `frontend/vercel.json` + `VITE_API_BASE_URL` in `frontend/src/api/client.js` + `frontend/.env.example` prepared and built (`vite build` `9.36s`) |
| **FastAPI Backend Hosting** | **READY (Requires External Persistent ASGI Host)** | Must run on persistent container host (Render / Railway / Fly.io), **NOT** ephemeral Vercel Serverless |
| **SQLite Persistence (`eventlens.db`)** | **READY (Local Verified; Cloud Requires Persistent Volume)** | Cloud deployment must mount persistent volume at `TRACEX_DB_PATH` or explicitly approve DB migration |

---

## 2. Exact Vercel Frontend Configuration

- **Framework Preset:** `Vite`
- **Root Directory:** `frontend`
- **Install Command:** `npm ci`
- **Build Command:** `npm run build`
- **Output Directory:** `dist`
- **SPA Routing (`frontend/vercel.json`):** Rewrites `/(.*)` -> `/index.html` so direct refresh on nested paths works cleanly.
- **Required Vercel Environment Variable:**
  - `VITE_API_BASE_URL` = `https://<your-deployed-tracex-backend>` (no trailing `/api`; omit locally to use Vite dev proxy `/api -> http://127.0.0.1:8000`).

---

## 3. External Backend Hosting Strategy (Render / Railway / Fly.io)

Why Vercel Serverless is **incompatible** with TraceX's FastAPI backend as-is:
1. SQLite (`backend/eventlens.db`) requires persistent writable disk storage across requests and restarts; serverless functions are ephemeral/stateless.
2. Startup lifespan imports the MITRE ATT&CK v20.1 STIX bundle (`55.2 MB` official JSON via `python backend/download_mitre_stix.py` or `5.1 MB` fallback) and runs ReportLab PDF generation.

**Recommended Backend Deployment Settings:**
- **Root Directory:** repo root (or `backend` with `PYTHONPATH` / parent `datasets/` accessible — deploy from repo root so `datasets/` and `backend/rules/` resolve cleanly).
- **Build Command:** `pip install -r backend/requirements.txt && python backend/download_mitre_stix.py`
- **Startup Command:** `uvicorn backend.main:app --host 0.0.0.0 --port $PORT` (or `cd backend && uvicorn main:app --host 0.0.0.0 --port $PORT`)
- **Required Backend Environment Variables:**
  - `ALLOWED_ORIGINS` = `https://<your-vercel-app>.vercel.app` (comma-separated, never `*` with `allow_credentials=True` in production)
  - `TRACEX_DB_PATH` = `/var/data/eventlens.db` (mounted persistent disk path)

---

## 4. Actual Verification vs. Manual Steps Remaining

- **VERIFIED locally:** Vite production build (`dist/`), `VITE_API_BASE_URL` fallback to `/api`, all backend pytest + acceptance tests, zero secrets committed.
- **NOT DEPLOYED / REQUIRES APPROVAL:** No code has been committed/pushed for the new UI redesign (`git status` shows uncommitted local changes), and live Vercel/Render cloud URLs have not yet been provisioned by the user.
