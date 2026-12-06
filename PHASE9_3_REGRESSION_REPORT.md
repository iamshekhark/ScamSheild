# ScamShield Phase 9.3 — Regression & Security Test Report

1. **Python Phase 9, 9.2 & 9.3 Suites (`ml/tests/test_phase9_3_shared_hosting.py`, `test_phase9_2_evidence_fusion.py`, `test_phase9_shadow_pipeline.py`):**
   - Result: **9/9 passed, 0 failed** (`0.171s`).
   - Verified: `v3.2.0-shadow` is `production_active: false`, `shadow_only: true`; legitimate Vercel/Netlify/Cloudflare Pages/Firebase apps score `< 0.50`; malicious brand-impersonation PaaS URLs score `>= 0.50`; `evaluate_evidence_fusion` exposes all 6 separate outputs and handles benign external OAuth forms cleanly; incomplete PaaS inspections return `UNVERIFIED_INCOMPLETE`.
2. **Node.js Regression & Brand Security Suites (`tests/uipath_false_positive_regression.test.js`, `phase7_5_frr_regression.test.js`, `phase7_4_brand_impersonation.test.js`):**
   - Result: **13/13 passed, 0 failed** (`0.213s`).
