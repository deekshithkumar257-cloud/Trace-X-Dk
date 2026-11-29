# 06 — Security and Configuration Review

- **Secrets & `.env` Handling:** Checked `git status` and tracked files — zero `.env` files, API keys, passwords, or private tokens are tracked or exposed in frontend/backend files or reports. Only placeholder templates (`backend/.env.example`, `frontend/.env.example`) exist.
- **Frontend / Backend Secret Separation:** `frontend/` only references `VITE_API_BASE_URL` (public backend API origin); all DB paths (`TRACEX_DB_PATH`) and CORS origin allowlists (`ALLOWED_ORIGINS`) remain strictly on the backend.
- **CORS Configuration (`backend/main.py:51-58`):** Explicit `ALLOWED_ORIGINS` list (no wildcard `*`); defaults safely to local Vite ports (`5173`, `5174`) and must be set via `ALLOWED_ORIGINS` env var in cloud deployments.
- **Defensive Philosophy & Epistemic Safety:** Alert confidence (`0–100` heuristic index), candidate MITRE ATT&CK mappings, and simulated-only playbooks (`[SIMULATION]`) remain intact with zero destructive response capabilities.
- **Report Sanitization:** Verification logs and screenshots contain only synthetic canonical demo telemetry (`m.vasquez`, `192.168.1.105`, `WORKSTATION-04`) and zero real credentials or private customer data.
