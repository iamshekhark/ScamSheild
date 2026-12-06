# Phase 7.4: Regression Test Report

## Executed Command
`node --test tests/phase7_4_brand_impersonation.test.js tests/rules.test.js tests/website_inspector_security.test.js tests/payment_verification.test.js tests/ocr_engine.test.js tests/phase5_10_verification.test.js tests/phase5_11_runtime_audit.test.js tests/phase6_payment_verification.test.js tests/phase6_2_edge_function_diagnosis.test.js tests/phase7_ai_insights.test.js tests/phase7_1_shadow_ai_reviewer.test.js tests/phase7_2_shadow_validation.test.js tests/phase7_3_shadow_repair.test.js`

## Results
- **Total:** `88` tests
- **Passed:** `86` (`0` failed)
- **Skipped:** `2` (`7.2-4` and `7.3-5` live Gemini API tests skipped locally because `GEMINI_API_KEY` is unset locally)
- **Phase 7.4 New Suite (`tests/phase7_4_brand_impersonation.test.js`):** `5/5` passing covering `amazon.jobs`, `www.amazon.jobs`, `account.amazon.jobs`, `passport.amazon.jobs`, uppercase/trailing-dot edge cases, `amazon.jobs.example.com`, `amazon-login.example.com`, `amaz0n.jobs.example.com`, `amazon-careers.example.org`, `amazon.jobs.security-example.com`, IP hosts, Punycode, malformed URLs, path/query brand strings, and verified OAuth redirects.
- **Existing Regression Suites (`rules.test.js`, `website_inspector_security.test.js`, `payment_verification.test.js`, `ocr_engine.test.js`, Phase 5/6/7):** All passing (`0` regressions).
