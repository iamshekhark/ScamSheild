# ScamShield — Shadow Observation Insertion Repair

**Date:** 2026-11-26  
**Target:** `supabase/functions/inspect-website/index.ts`

---

## 1. Fixes Implemented

1. **Idempotent Observation ID (`buildStableObservationId`):** Derives `obs_<sha256_prefix_16>` from `user.id + safeUrl + minuteBucket` and uses `.upsert(record, { onConflict: "observation_id", ignoreDuplicates: true })` to prevent duplicate observations.
2. **Structured Error Logging (`persistShadowObservationSafe`):** Inspects `{ error: insertErr }` returned by PostgREST and logs structured JSON (`event: "shadow_observation_insert_failed"`, `observation_id`, `code`, `message`) without exposing secrets or failing the user's inspection.
3. **Failed Inspection Recording:** `UNABLE TO INSPECT` early returns now also record `inspection_completeness: "failed"` (`disagreement_category: "inspection_failure"`) non-blockingly.
