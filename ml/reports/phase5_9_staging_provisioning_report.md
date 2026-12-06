# ScamShield Phase 5.9 — Staging Provisioning Report

**Date:** 2026-11-26  
**Status:** **`BLOCKED — USER ACTION REQUIRED`**

---

## 1. Exact Provisioning Checklist & Required User Actions

Because only one Supabase project is linked and external cloud credentials are unavailable, no remote project was created or modified. To unblock staging, the operator must:

1. **Create a Separate Staging Supabase Project** (e.g., `scamshield-staging`) in the Supabase Dashboard — **must** have a different 20-char `project-ref` from `supabase/.temp/project-ref`.
2. **Generate Staging-Only Secrets (Never Reuse Production):**
   - `STAGING_SUPABASE_PROJECT_REF` (new staging project ref)
   - `STAGING_SUPABASE_URL` & `STAGING_SUPABASE_SERVICE_ROLE_KEY` (from staging project settings)
   - `SHADOW_BRIDGE_TOKENS` (two comma-separated random >=32-char staging-only bearer tokens for rotation)
   - `SHADOW_BRIDGE_URL` (HTTPS URL of the deployed staging FastAPI bridge)
   - `SHADOW_ENVIRONMENT=staging`
3. **Run Preflight Verification:** Execute `node scripts/verify_staging_isolation.js` with staging env vars set.
4. **Deploy Staging Bridge & Apply Migrations:**
   - Deploy `ml/shadow_service/render.staging.yaml` (`ml/shadow_service/Dockerfile`) to Render/container host.
   - Apply `supabase/migrations/20261126000000_phase5_4_shadow_observation.sql` to the **staging** project only.
   - Set `SHADOW_BRIDGE_URL`, `SHADOW_BRIDGE_TOKEN`, `SHADOW_ENVIRONMENT=staging`, and `SHADOW_CAMPAIGN_SOURCE=controlled_staging` on the staging Supabase Edge Functions and deploy `inspect-website` to **staging** only.
