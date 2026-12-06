# ScamShield Phase 5.10 — Test Report

**Date:** 2026-11-26

---

## 1. Automated Commands & Actual Outputs

### A. Dashboard Production Build
```powershell
npm --prefix dashboard run build
```
- **Output:** `tsc && vite build` → `✓ 137 modules transformed.` → `✓ built in 1.92s`
- **Exit Code:** `0`

### B. Node.js Phase 5.10 & Regression Suites
```powershell
node --test tests/phase5_10_verification.test.js tests/shadow_ux_states.test.js tests/shadow_dataflow_17cases.test.js tests/phase5_8_pipeline_and_isolation.test.js tests/phase5_7_regression.test.js tests/phase5_4_shadow_isolation.test.js tests/phase5_3_regression.test.js tests/phase5_2_inspection_matrix.test.js tests/website_inspector_security.test.js tests/rules.test.js tests/auto_website_protection.test.js tests/text_email_website_isolation.test.js tests/payment_verification.test.js tests/ocr_engine.test.js tests/phase4_ai_detection_reliability.test.js tests/ml_calibration_and_confidence.test.js
```
- **Output:** `tests 99 | pass 99 | fail 0 | duration_ms 753.5552`
- **Exit Code:** `0`

### C. Python ML Test Suite
```powershell
& "C:\Users\shekh\AppData\Local\Python\pythoncore-3.14-64\python.exe" -m unittest discover -s ml/tests -v
```
- **Output:** `Ran 31 tests in 8.162s — OK`
- **Exit Code:** `0` (only Starlette httpx deprecation warning)

---

## 2. Phase 5.10 Test Case Coverage (`tests/phase5_10_verification.test.js`)

All 12 required Phase F checks are covered and passing:
1. Fallback `70%` confidence is not presented as calibrated probability (`5.10-01`).
2. Risk score, detection confidence, model probability, inspection completeness, and verification remain separate (`5.10-01 & 02`).
3. Accuracy is not calculated without confirmed ground truth (`5.10-03`).
4. Unreviewed records are excluded from FPR/FNR (`5.10-04`).
5. Missing model probability is not converted to zero (`5.10-05`).
6. HTTP 200 with insufficient content is not complete (`5.10-06`).
7. Redirect challenges (Google Sorry, CAPTCHA, `Redirecting...`, 403, 429, normal 302, cross-domain, failed) are distinguished (`5.10-07`).
8. AI unavailable is not interpreted as malicious (`5.10-08`).
9. Bridge unavailable does not alter production verdict (`5.10-09`).
10. Independent reviewer labels stored separately with provenance, identity, and optional second reviewer (`5.10-10`).
11. Domain leakage prevention verified in Python ML suite (`test_website_splits_zero_domain_leakage`, `test_v5_1_splits_zero_domain_leakage_and_preserved_v5`).
12. Existing deterministic & security regression suites (`99/99` Node, `31/31` Python) continue passing.
