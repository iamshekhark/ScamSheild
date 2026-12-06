# ScamShield Phase 9.2 — Regression & Security Test Report

1. **Python Phase 9 & 9.2 Suites (`ml/tests/test_phase9_2_evidence_fusion.py`, `ml/tests/test_phase9_shadow_pipeline.py`):**
   - Result: **7/7 passed, 0 failed** (`0.180s`).
   - Verified: PaaS sites without DOM inspection return `UNVERIFIED_INCOMPLETE` (`incomplete`, never `SAFE` or `CRITICAL`); legitimate PaaS with clean DOM returns `SAFE`; FN cases with external credential form escalate to `HIGH (75)`; `registry.json` remains `active_version: null`; `v3.0.0-shadow` & `v3.1.0-shadow` remain `production_active: false`, `shadow_only: true`.
2. **Node.js Regression & Brand Security Suites (`tests/uipath_false_positive_regression.test.js`, `phase7_5_frr_regression.test.js`, `phase7_4_brand_impersonation.test.js`):**
   - Result: **13/13 passed, 0 failed** (UiPath, Amazon, Paytm, IRCTC, Razorpay, Microsoft OAuth, Mozilla, MIT OCW, phishing/malware & lookalike fixtures).
