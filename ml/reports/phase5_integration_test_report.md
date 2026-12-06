# ScamShield Phase 5 — Integration Test Report

**Date:** 2026-11-26  
**Scope:** Frontend build, Node.js security/rule/isolation suites, and Python ML pipeline/Phase 4/Phase 5 suites

---

## 1. Executed Test Suites & Observed Results

| Suite | Command | Result | Scope |
|---|---|---|---|
| **Dashboard TypeScript + Vite Build** | `npm --prefix dashboard run build` | PASS (exit code `0`) | Full React dashboard including `WebsiteInspector.tsx` and `App.tsx` |
| **Node.js Security, Rules & Isolation Tests** | `node --test tests/website_inspector_security.test.js tests/rules.test.js tests/auto_website_protection.test.js tests/text_email_website_isolation.test.js tests/payment_verification.test.js tests/ocr_engine.test.js` | `49/49` PASS, `0` failed | SSRF/URL validation, IRCTC/prize rules, auto-protection, cross-modal isolation, payment & OCR |
| **Python ML Unit & Regression Tests** | `python.exe -m unittest discover -s ml/tests -v` | `16/16` PASS, `0` failed | Dataset leakage checks, calibration, Phase 4 OCR/Message/UPI/Correlator, Phase 5 website model & hard-negatives |

---

## 2. Release & Activation Gate Status

- `ml/artifacts/registry.json`: `website-content-model-v1.0.0` has `production_active: false`.
- `website-content-model-v1.0.0` readiness: **`NEEDS MORE DATA`** (`0/3` legitimate test pages, `95% Wilson UCB = 0.5615`, `test_acc = 0.6667`, `macro_f1 = 0.5079`).
- No production model activation or Supabase Edge Function / extension deployment was performed.
