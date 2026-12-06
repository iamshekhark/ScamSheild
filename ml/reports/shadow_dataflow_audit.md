# ScamShield — Shadow Dataflow Audit

**Date:** 2026-11-26  
**Scope:** End-to-end trace from `WebsiteInspector.tsx` -> `inspect-website/index.ts` -> `ml/shadow_service/app.py` -> Supabase `shadow_observations` / `shadow_review_labels` -> `ShadowEvaluation.tsx`

---

## 1. Exact Root Causes Identified

1. **Missing Database Tables on Connected Supabase Project (`PGRST205`):**
   - Direct HTTP PostgREST probe to `twrdubnndhgbqlaeeabl.supabase.co/rest/v1/shadow_observations` returned:
     `STATUS: 404 BODY: {"code":"PGRST205","message":"Could not find the table 'public.shadow_observations' in the schema cache"}`.
   - Because `20261126000000_phase5_4_shadow_observation.sql` was never applied to `twrdubnndhgbqlaeeabl` (which is marked `production`), both inserts and dashboard queries fail.
2. **Silent Insert Failure & Random IDs in `inspect-website/index.ts`:**
   - `await supabase.from("shadow_observations").insert(...)` did not check `{ error: insertErr }`, silently discarding `PGRST205` / RLS errors.
   - `observation_id` used `crypto.randomUUID()` without idempotency, and `UNABLE TO INSPECT` failures were not logged.
3. **Dashboard Metrics & Retrieval Bugs (`ShadowEvaluation.tsx`):**
   - `lowConf` used `calibrated_probability ?? 0`, counting missing/`unavailable` predictions as `0.0 < 0.4`.
   - `p50Latency` / `p95Latency` included `0` latency for unexecuted observations.
   - No pagination (`range(from, to)`), no explicit `getVerifiedCloudSession()` check, and no environment badge.
