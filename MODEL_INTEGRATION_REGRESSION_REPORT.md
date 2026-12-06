# ScamShield — Phases 8 & 9: Model Integration, Regression & Reliability Gates Report

**Date:** 2026-12-06  
**Active Production Model:** None (`ml/artifacts/registry.json` `active_version: null`; deterministic rules in `supabase/functions/_shared/detectionEngine.ts`)  
**Audited Shadow Candidates:** `url-model-v3.2.0-shadow` (`ml/artifacts/url_model_url-model-v3.2.0-shadow.joblib`) & `website-content-model-v1.2.0` (`ml/artifacts/website_model_website-content-model-v1.2.0.joblib`), `production_active: false`

---

## 1. Phase 8 — End-to-End Integration & Regression Test Results

1. **Python ML & Shadow Service Suite (`python -m pytest ml/tests -q`)**:
   - **Result:** **`47 passed`** in `16.39s` (`0` failed, `0` skipped).
   - **Verified Behaviors:**
     - SHA-256 artifact verification against `registry.json` and safe model loading in `ml/shadow_service/app.py`.
     - Strict schema validation, malformed request rejection, rate-limiting, and no live URL fetching.
     - Exact training/inference feature parity (`max_diff = 0.0` for `Phase9_3UrlFeaturizer`).
     - Task isolation across `url`, `website_content`, `email`, `message`, and `ocr`.
     - Shadow isolation (`production_active: false`; candidate model failure or `BRIDGE UNAVAILABLE` never crashes the app or alters production verdicts).

2. **Node.js Security, Completeness & Dashboard Regression Suites (14 files)**:
   - **Command:** `node --test tests/phase10_19_executable_scoring.test.js tests/phase10_17_completeness_semantics.test.js tests/phase10_13_inspector_ux.test.js tests/phase10_10_partial_verdict_fix.test.js tests/phase10_5b_cors_remediation.test.js tests/phase10_5_completeness_and_truncation.test.js tests/phase10_2_integration_validation.test.js tests/phase10_1_inspector_fixes.test.js tests/website_inspector_security.test.js tests/phase5_2_inspection_matrix.test.js tests/phase8_8_fixes.test.js tests/uipath_false_positive_regression.test.js tests/interactive_threat_signatures.test.js tests/monitored_threat_signatures_ui.test.js`
   - **Result:** **`58/58 passed`** (`0` failed, `0` skipped, `1193.64ms`).
   - **Verified Behaviors:**
     - No `HIGH` finding (e.g., `EXECUTABLE_DOWNLOAD_LINK`) can coexist with a `0/100 SAFE` result (Phase 10.19).
     - Incomplete/truncated/challenge inspections return `UNVERIFIED_INCOMPLETE` / `UNABLE TO INSPECT` and never become `SAFE` (Phases 10.1, 10.5, 10.10, 10.17).
     - `0.7` fallback confidence is never presented as calibrated probability.
     - Deterministic rules + Severity Floor Guarantee protect `uipath.com` / `account.uipath.com` and catch `paypa1.com` / punycode when ML is unavailable or uncertain.

3. **Dashboard Production Build (`npm --prefix dashboard run build`)**:
   - **Result:** Passed (`144 modules transformed`, `built in 3.28s`, `0` errors).

---

## 2. Phase 9 — Performance & Reliability Gate Evaluation

| Gate Criterion | Status | Observed Evidence |
|---|---|---|
| No known train/test leakage | **PASS (with disclosure)** | `0` `evaluation_group_id` overlap across Phase 9.6 splits; `1,960` historical records quarantined; `1` `synthetic_seed` row disclosed. |
| No training/inference feature mismatch | **PASS** | `0.0` max diff across batch vs. single-sample inference (`3,527` features). |
| Reproducible artifact & checksum | **PASS** | `seed=42`, SHA-256 recorded (`72b849...`). |
| Safe fallback & shadow isolation | **PASS** | `production_active: false`; deterministic fallback verified. |
| Independent FPR `<= 0.10%` & statistical power | **FAIL / INSUFFICIENT** | `locked_final_test.csv` (`N=30`) shows `15.00%` FPR (`3/20`, 95% CI `[5.24%, 36.04%]`); `provider_heldout_eval.csv` (`N=12`) shows `30.00%` FPR (`3/10`). |
| Calibration on out-of-distribution test | **FAIL / DEGRADED** | `dev_val` ECE `0.0122` degraded to `0.1239` on `locked_final_test.csv` and `0.2198` on `provider_heldout_eval.csv`. |

**Phase 9 Gate Outcome:** **`INSUFFICIENT_EVIDENCE`** (candidate ML models are **blocked from production activation** and remain strictly in Shadow Mode).
