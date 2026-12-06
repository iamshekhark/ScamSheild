# ScamShield Phase 9 — Regression & Security Test Report

## 1. Python Shadow Pipeline & Dataset Tests (`ml/tests/test_phase9_shadow_pipeline.py`)
- Command: `python -m unittest ml/tests/test_phase9_shadow_pipeline.py -v`
- Result: **4/4 passed, 0 failed**
- Verified: `scamshield-intelligence/` manifest counts and `CONFLICTING_EVIDENCE` quarantine, IDN/Punycode & PSL extraction (`bücher.example.de` -> `example.de`, `irctc.co.in`, `uipath.com`), `url-model-v3.0.0-shadow` shadow-only flags (`production_active=False`, `shadow_only=True`), `0` FPs on UiPath/Microsoft OAuth/Paytm OAuth, `0` FNs on SBI/Amazon/IP/Subdomain-spoof fixtures, and `registry.json` `active_version: null`.

## 2. Node.js Regression & Security Suites
- `tests/uipath_false_positive_regression.test.js`: **4/4 passed** (UiPath domains & Auth0 OIDC URL, query-string isolation, phishing detection, uncorroborated ML authority cap, `UNABLE_TO_VERIFY` never maps to `SAFE`).
- `tests/ml_audit_critical_fixes.test.js`, `ml_browser_inference.test.js`, `ml_calibration_and_confidence.test.js`, `ml_hybrid_integration.test.js`, `rules.test.js`, `text_email_website_isolation.test.js`, `phase7_4_brand_impersonation.test.js`, `phase7_5_frr_regression.test.js`, `auto_website_protection.test.js`: **56/56 passed**.

**Total Automated Tests Executed:** **64/64 passed, 0 failed** (`60` Node.js + `4` Python).
