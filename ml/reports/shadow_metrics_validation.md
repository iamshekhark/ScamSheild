# ScamShield — Shadow Metrics Validation

**Date:** 2026-11-26  
**Target:** `computeShadowMetrics` in `dashboard/src/components/ShadowEvaluation.tsx`

---

## 1. Fixes Implemented & Verified

- **Missing Values Never Counted as Zero:** `highConf`, `midConf`, `lowConf` now filter strictly to `website_v1_2_output?.status === "executed" && typeof calibrated_probability === "number"` with denominator `v12ConfTotal`.
- **Latency Exclusion:** `avgLatency`, `p50Latency`, `p95Latency` now average/sort only observations where at least one shadow model actually executed (returning `"N/A"` when `0` executed).
- **Ground-Truth FP/FN:** Computed strictly from `confirmed_legitimate` / `confirmed_malicious` analyst reviews where `v1.2` executed (`eligibleLegitV12Count` / `eligibleMalV12Count`).
