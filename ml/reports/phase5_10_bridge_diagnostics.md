# ScamShield Phase 5.10 — Bridge Diagnostics Report

**Date:** 2026-11-26  
**Primary File:** `dashboard/src/components/ShadowEvaluation.tsx`

---

## 1. Explaining `BRIDGE NOT CONFIGURED` with Existing Observations

When observations exist in Supabase (`totalCount > 0`) while `SHADOW_BRIDGE_URL` / `SHADOW_BRIDGE_TOKEN` are unset in Edge Function secrets:
- Observation persistence **succeeded** (`PERSISTED`).
- Candidate model inference was **not attempted** (`bridge_status: "unavailable"`, `reason: "bridge_not_configured"`).
- Reporting `0/4` as model accuracy or `OK: 0/4` is misleading.

---

## 2. Diagnostics Added to `ShadowEvaluation.tsx`

`computeShadowMetrics` and `deriveOperationalStates` now surface distinct diagnostics:
- **Supabase Observation Persistence:** `PERSISTED (N obs)`
- **Bridge Configuration Status:** `BRIDGE NOT CONFIGURED` vs `BRIDGE UNAVAILABLE` vs `MODEL EXECUTION UNAVAILABLE` vs `BRIDGE CONNECTED`
- **Inference Attempted:** `inferenceAttempted / total`
- **Inference Succeeded:** `anyModelExecutedCount / total` (explicitly labeled as execution coverage, **not** model accuracy)
- **Models Actually Executed:** `executedModelVersions` (`url-model-v1.0.0`, `website-content-model-v1.1.0`, `website-content-model-v1.2.0` or `"None executed"`)
- **Exact Failure Reasons:** `bridgeFailureReasons` (`bridge_not_configured`, `timeout`, `invalid_response`, etc.)
- **Last Successful Bridge Execution:** `lastSuccessfulBridgeAt` timestamp or `"Never"`
