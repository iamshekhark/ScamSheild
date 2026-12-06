# ScamShield — UiPath Regression Test Report

**Status:** `CONFIRMED_FALSE_POSITIVE` (Fixed Locally & Verified)
**Model Version Inspected:** `url_classifier.json` (`model_version: "2.1.0"`, `activation_status: "disabled_insufficient_sample_size"`, `is_production_ready: false`)

## Test Suites Executed

1. **UiPath Targeted Regression Suite (`tests/uipath_false_positive_regression.test.js`)**
   - Command: `node --test tests/uipath_false_positive_regression.test.js`
   - Result: **4/4 passed, 0 failed**
   - Verified:
     - `https://uipath.com`, `https://www.uipath.com`, `https://account.uipath.com`, and full Auth0/OIDC login URL (`https://account.uipath.com/u/login?state=...&redirect_uri=...`) all return `0 / SAFE` with `shadow_only: true` and no `ML_CLASSIFICATION_ALERT`.
     - Query-string stripping keeps `feature_coverage` identical between query-bearing and path-only `url` ML inputs.
     - Known phishing fixture (`http://sbi-reward-points-claim.xyz/update-kyc`) remains `100 / CRITICAL`; `uipath-login.example/verify` triggers `SUSPICIOUS_KEYWORD`; uncorroborated ML-only `CRITICAL` in `mergeLayeredResults` is capped to `MEDIUM (<= 55)` with `should_block: false`.
     - Verified OAuth/legitimate domains (`accounts.google.com/o/oauth2/v2/auth`, `www.amazon.in`, `github.com/login/oauth/authorize`) return `0 / SAFE`; `UNABLE_TO_VERIFY` never maps to `SAFE`.

2. **Existing ML, Rules, Brand Impersonation, FRR & Auto-Protection Suites**
   - Command: `node --test tests/ml_audit_critical_fixes.test.js tests/ml_browser_inference.test.js tests/ml_calibration_and_confidence.test.js tests/ml_hybrid_integration.test.js tests/rules.test.js tests/text_email_website_isolation.test.js tests/phase7_4_brand_impersonation.test.js tests/phase7_5_frr_regression.test.js tests/auto_website_protection.test.js`
   - Result: **56/56 passed, 0 failed**
   - Verified all prior invariants (AUDIT-01..09, ML-INF-01..05, HYBRID-01..05, 0% FRR on Phase 7.5 dataset, brand impersonation, and auto website protection).

**Total Local Tests Executed:** **60/60 passed, 0 failed**.
No production deployments, Supabase changes, model promotions, or threshold modifications were performed.
