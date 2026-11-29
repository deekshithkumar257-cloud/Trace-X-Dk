# 05 — GitHub and Vercel Deployment

- **Git Branch & Status:** `clean-v5` (base commit `68fe128`), uncommitted local UI transformation & Vercel config changes; remote `dk -> https://github.com/deekshithkumar257-cloud/Trace-x.git`.
- **GitHub Readiness:** `.gitignore` properly excludes `node_modules/`, `dist/`, `__pycache__/`, `.pytest_cache/`, `.env*`, `backend/eventlens.db`, `datasets/enterprise-attack-official.json`, and `output/trace_x_test_30mb.csv`.
- **Vercel Frontend Compatibility:**
  - Root Directory: `frontend`
  - Build Command: `npm run build` | Output Directory: `dist`
  - SPA Config (`frontend/vercel.json`): `rewrites` `/(.*)` → `/index.html`
  - API URL Config (`frontend/src/api/client.js`): Reads `import.meta.env.VITE_API_BASE_URL` (falls back to `/api` for Vite dev proxy).
- **Backend & Database Hosting Limitations:**
  - Vercel Serverless Functions are ephemeral and cannot safely persist `backend/eventlens.db` writes across restarts/cold starts.
  - Production hosting requires an external persistent container platform (Render / Railway / Fly.io) running `uvicorn` with a mounted persistent volume (`TRACEX_DB_PATH`) and `ALLOWED_ORIGINS` set to the Vercel domain.
- **Deployment Status:** **READY** (configured and built locally; live GitHub push and Vercel/Render online deployments **NOT EXECUTED / REQUIRES APPROVAL**).
