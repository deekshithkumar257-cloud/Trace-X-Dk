# TRACEX — Vercel & Production Deployment Report

**Date:** 2026-11-29

---

## 1. Frontend Deployment on Vercel — **READY**

| Requirement | Verified Configuration | Status |
|---|---|---|
| Build Framework | Vite (`frontend/package.json`: `"build": "vite build"`) | **PASS** |
| Output Directory | `frontend/dist` (`frontend/vercel.json`: `"outputDirectory": "dist"`) | **PASS** |
| SPA Routing Fallback | `frontend/vercel.json` rewrites `/(.*) -> /index.html` (direct refresh on `/incidents`, `/logs`, `/mitre`, etc. verified locally) | **PASS** |
| API Base URL Config | `frontend/src/api/client.js` reads `import.meta.env.VITE_API_BASE_URL` and falls back to `'/api'` locally via Vite dev proxy | **PASS** |
| No Hardcoded Localhost | Zero hardcoded `127.0.0.1` / `localhost` URLs in `frontend/src/` production code | **PASS** |
| Production Build Check | `npm run build` passes cleanly (`3126` modules, `0` errors) | **PASS** |
| Runtime Secrets Exposure | Only public API origin `VITE_API_BASE_URL` uses `VITE_` prefix | **PASS** |

### Required Vercel Project Settings
- **Root Directory:** `frontend`
- **Build Command:** `npm run build`
- **Output Directory:** `dist`
- **Environment Variable:** `VITE_API_BASE_URL=https://<your-hosted-fastapi-domain>` (no trailing slash)

---

## 2. Backend & Database Deployment Audit — **CRITICAL LIMITATIONS DOCUMENTED**

> [!IMPORTANT]
> Deploying the React frontend to Vercel does **NOT** deploy the FastAPI backend (`backend/`) or SQLite database (`backend/eventlens.db`).

### Why Backend Cannot Run Directly as Ephemeral Vercel Serverless Functions
1. **SQLite Persistence:** `backend/database.py` writes ingested events, alerts, cases, notes, hash-chained audit logs, and playbook history to a local SQLite file (`TRACEX_DB_PATH` / `backend/eventlens.db`). Vercel Serverless Functions use ephemeral read/write `/tmp` storage that resets across invocations and instances.
2. **Startup Lifespan & Memory/Size:** `backend/main.py` initializes SQLite tables, loads YAML rules, and ensures STIX 2.1 ATT&CK objects (`datasets/mitre_attack_stix_v16_1.json` / `26,699` STIX objects) during FastAPI `lifespan` startup, and generates multi-page PDFs with ReportLab.

### Recommended Production Hosting Architecture
1. **Frontend (Vercel):** Host `frontend/` on Vercel with `VITE_API_BASE_URL` pointing to the backend URL.
2. **Backend (Persistent ASGI Container Host):** Deploy `backend/` on **Render**, **Railway**, **Fly.io**, or **Docker/VM** running:
   ```bash
   uvicorn main:app --host 0.0.0.0 --port $PORT
   ```
3. **Persistent Storage:** Attach a persistent volume/disk to the backend container and set `TRACEX_DB_PATH=/var/data/eventlens.db` (or migrate to managed PostgreSQL if horizontal scaling across multiple backend replicas is required).
4. **CORS Configuration:** Set `ALLOWED_ORIGINS` on the backend host to include your exact Vercel production and preview origins (e.g. `https://tracex.vercel.app`).

---

## 3. Cloud Deployment Verification Status
- **Local Production Build + SPA Fallback + Proxy:** **VERIFIED**
- **Live Cloud Hosting (Vercel + Render/Railway cross-origin end-to-end):** **NOT TESTED** (external cloud accounts/deployments not provisioned in this local workspace).
