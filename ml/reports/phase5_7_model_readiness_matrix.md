# ScamShield Phase 5.7 — Final Model Readiness Matrix

**Date:** 2026-11-26

---

## 1. Per-Model Readiness Table

| Criterion | `url-model-v1.0.0` | `website-content-model-v1.1.0` | `website-content-model-v1.2.0` | Deterministic Engine |
|---|---|---|---|---|
| **Dataset integrity** | Verified (`splits_v5_1`) | Verified (`splits_v5_1`) | Verified (`splits_v5_1`) | Rule-based |
| **Domain leakage** | None (`0`) | None (`0`) | None (`0`) | N/A |
| **Temporal leakage** | Assessed (`v5_1`) | Assessed (`v5_1`) | Assessed (`v5_1`) | N/A |
| **Legitimate FPR (`<=0.10%` supported)** | **Fail** (`0.383%`, `10/16` reg FP) | **Fail** (`0.160%` @0.50; `6/16` reg FP; UCB `0.232%` @0.75) | **Fail** (`0.191%` @0.50; `5/16` reg FP) | **Pass** on `9/9` tested legit portals |
| **Malicious recall (with CI)** | `100%` (`[99.87%, 100%]` on `v5_1`) | `99.60%` (`[99.29%, 99.77%]`) | `99.66%` (`[99.38%, 99.82%]`) | `100%` on tested suite |
| **Calibration** | `ECE=0.0017` (URL-skewed) | `ECE=0.0018` (URL-skewed) | `ECE=0.0022` (URL-skewed) | Deterministic |
| **Regression tests (32-case)** | `10` FP, `1` FN | `6` FP, `3` FN | `5` FP, `1` FN | **Pass** |
| **Operational reliability & Security** | Verified (bridge) | Verified (bridge) | Verified (bridge) | Verified |
| **Shadow isolation** | Verified | Verified | Verified | Production |
| **READINESS STATUS** | **`SHADOW ONLY`** | **`NEEDS MORE DATA`** | **`NEEDS MORE DATA`** | **Production Active** |
