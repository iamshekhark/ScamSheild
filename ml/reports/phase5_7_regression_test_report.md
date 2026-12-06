# ScamShield Phase 5.7 — Regression Test Report

**Date:** 2026-11-26  
**Suites:** `tests/phase5_7_regression.test.js`, all existing Node.js suites (`60` tests), and all Python ML suites (`30` tests)

---

## 1. Results Summary

- **Phase 5.7 Deterministic Regression Suite (`tests/phase5_7_regression.test.js`):** PASS (`0` FPs across Amazon bestseller, Spanish gov, Paytm same-origin OTP, IRCTC, HDFC, Microsoft login, F-Droid, Mozilla Support, Razorpay; `0` FNs across Fake Microsoft support, Malicious APK download, External credential collection, Remote-access support scam).
- **Full Node.js Test Suite:** `60 / 60` passed, `0` failed.
- **Full Python ML Test Suite:** `30 / 30` passed, `OK`.
- **Dashboard Build (`tsc && vite build`):** Exit code `0`.
