# ScamShield Phase 5.8 — Architecture Audit & Gap Analysis

**Date:** 2026-11-26  
**Scope:** Phase 5.4–5.7 artifacts, `inspect-website/index.ts`, `ml/website_model/shadow_pipeline.py`, `ShadowEvaluation.tsx`, Supabase project setup

---

## 1. External Infrastructure Blockers (Deployment Stopped per Constraint 5)

- **Supabase Project Check (`supabase/.temp/project-ref`):** Only **one** remote Supabase project is linked. No separate staging Supabase project, staging database, or staging service-role credentials exist.
- **Cloud Deployment Check:** No remote cloud deployment credentials or staging bridge URL are provisioned in this offline environment.
- **Decision:** Per Mandatory Safety Constraint 5 (*"If a separate staging Supabase project and isolated infrastructure are unavailable, STOP deployment work and document the blockers"*), **all remote deployment actions are halted**.

---

## 2. Local Verifiable vs External-Only Gap Analysis

| Capability | Local Verification | External Infrastructure Required |
|---|---|---|
| **Bridge Failure States (`auth_failure`, `model_version_mismatch`, `timeout`, `invalid_response`, `unavailable`)** | Verifiable in `inspect-website/index.ts` & Node tests | Remote Deno Edge Runtime execution |
| **Domain-Grouped Statistical Evidence (`3,000` legit domain checkpoint)** | Verifiable in `shadow_pipeline.py` & Python tests | Live staging observation collection |
| **Dashboard HTML/DOM vs URL-only & Reviewed/Unreviewed Counts** | Verifiable in `ShadowEvaluation.tsx` & `tsc && vite build` | Live staging Supabase DB queries |
| **Live Supabase-to-Bridge Persistence & 90-Day Cron Cleanup** | SQL migration & RLS verified statically | Separate staging Supabase project |
