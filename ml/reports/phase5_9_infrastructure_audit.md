# ScamShield Phase 5.9 — Infrastructure Audit

**Date:** 2026-11-26  
**Scope:** `supabase/.temp/project-ref`, `supabase/config.toml`, `supabase/migrations/`, `ml/shadow_service/Dockerfile`, `ml/shadow_service/render.staging.yaml`, `ml/requirements.txt`, Phase 5.5–5.8 artifacts

---

## 1. Local Configuration vs Deployed Infrastructure

| Resource | Local Configuration Status | Actual Deployed / Provisioned Status |
|---|---|---|
| **Supabase Project (`supabase/.temp/project-ref`)** | Single 20-char project ref linked (`scamshield`). | **No separate staging Supabase project provisioned.** |
| **Supabase CLI (`supabase`)** | Not installed (`Get-Command supabase` returned empty). | Cannot link/push staging migrations without CLI & staging project ref. |
| **Shadow Observation Migration (`20261126000000_phase5_4_shadow_observation.sql`)** | Present locally with RLS & `90-day` retention. | Not applied to staging (no staging DB exists). |
| **FastAPI Shadow Bridge (`ml/shadow_service/app.py`, `Dockerfile`, `render.staging.yaml`)** | Present locally; `ml/requirements.txt` exists (`True`). | Not deployed to Render/cloud (no cloud deploy credentials). |
| **Docker Engine (`docker.exe`)** | Binary installed (`C:\Program Files\Docker\Docker\resources\bin\docker.exe`). | `docker info` exited `1` (`permission denied` on `npipe:////./pipe/docker_engine` in sandbox). |
| **Staging Preflight Script (`scripts/verify_staging_isolation.js`)** | Created in Phase 5.9 to enforce distinct project refs & secret hygiene. | Ready for operator execution once staging project is created. |
