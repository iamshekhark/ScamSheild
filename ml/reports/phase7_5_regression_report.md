# Phase 7.5: Regression Report

## Executed Suites
1. **Node Regression Suite (`14` files):** `90 passed, 0 failed, 2 skipped` (`7.2-4` and `7.3-5` live Gemini calls skipped locally without `GEMINI_API_KEY`).
   - `tests/phase7_5_frr_regression.test.js`: `4/4` passing (Website, Email, Message, Payment).
   - `tests/phase7_4_brand_impersonation.test.js`: `5/5` passing.
   - `tests/rules.test.js` (`14/14`), `tests/website_inspector_security.test.js` (`4/4`), `tests/payment_verification.test.js` (`9/9`), `tests/ocr_engine.test.js` (`14/14`), `tests/phase5_10_verification.test.js` (`5/5`), `tests/phase5_11_runtime_audit.test.js` (`3/3`), `tests/phase6_payment_verification.test.js` (`4/4`), `tests/phase6_2_edge_function_diagnosis.test.js` (`3/3`), `tests/phase7_ai_insights.test.js` (`12/12`), `tests/phase7_1_shadow_ai_reviewer.test.js` (`5/5`), `tests/phase7_2_shadow_validation.test.js` (`4/4`), `tests/phase7_3_shadow_repair.test.js` (`4/4`).
2. **Python ML Suite (`pytest ml/tests -q`):** `31 passed, 0 failed`.
