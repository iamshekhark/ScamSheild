# ScamShield Phase 5.11 — Dashboard & Database Consistency

**Date:** 2026-11-26  
**Test Suite:** `tests/phase5_11_runtime_audit.test.js` (`5.11-3 & 4`) + `tests/shadow_ux_states.test.js`

---

## 1. Verified Consistency (`computeShadowMetrics` & `deriveOperationalStates`)

Tested against a 4-row dataset matching the `shadow_observations` + `shadow_review_labels` schema (2 rows with `bridge_not_configured`, 2 rows with all 3 models executed; 3 reviewed rows including 1 `inconclusive`):

- **Observation Count:** `total === 4`
- **Unique Domain Count:** `uniqueDomains === 3` (`amazon.in`, `sbi.co.in`, `evil-kyc.xyz`)
- **Model Execution Coverage:** `executedV12 === 2` (`2/4`), `executedModelVersions` lists `["url-model-v1.0.0", "website-content-model-v1.1.0", "website-content-model-v1.2.0"]`
- **Bridge Failures:** `bridgeOk === 2`, `bridgeFailed === 2`
- **Human-Reviewed Cases:** `reviewedCount === 3`, `unreviewedCount === 1`, `inconclusiveCount === 1`
- **Error Rates:** `accuracyV12 === "100.00"`, `fpV12 === 0`, `fnV12 === 0` (computed exclusively from the 2 eligible `confirmed_legitimate` / `confirmed_malicious` executed records; `inconclusive` and unreviewed rows excluded)
- **Distinct States:** `CONNECTED — DATA AVAILABLE`, `CONNECTED — NO OBSERVATIONS`, `BRIDGE NOT CONFIGURED`, `BRIDGE UNAVAILABLE`, `MODEL EXECUTION UNAVAILABLE`, and `DATABASE ERROR` remain strictly distinct.
