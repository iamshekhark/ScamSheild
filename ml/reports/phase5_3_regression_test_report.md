# ScamShield Phase 5.3 — Regression Test Report

**Date:** 2026-11-26  
**Test Suite:** `tests/phase5_3_regression.test.js` (`16` cases + duplicate-signal guard)

---

## 1. Per-Case Regression Results

| # | Test Case | Expected | Actual Score | Triggered Rules | Status |
|---|---|---|---:|---|---|
| 1 | Paytm same-origin OTP checkout | SAFE (`<20`) | `0` | None | **PASS** |
| 2 | Legitimate bank OTP authentication | SAFE (`<20`) | `0` | None | **PASS** |
| 3 | Amazon homepage and product page | SAFE (`<20`) | `0` | None | **PASS** |
| 4 | Amazon checkout | SAFE (`<20`) | `0` | None | **PASS** |
| 5 | Spanish government portal | SAFE (`<20`) | `0` | None | **PASS** |
| 6 | Microsoft OAuth | SAFE (`<20`) | `0` | None | **PASS** |
| 7 | Legitimate remote-support software site | SAFE (`<20`) | `0` | None | **PASS** |
| 8 | Legitimate APK distribution site | SAFE (`<20`) | `0` | None | **PASS** |
| 9 | Fake Paytm OTP collection | THREAT (`>=70`) | `100` | `RISKY_TLD, BRAND_TYPOSQUAT, CREDENTIAL_HARVESTING_OTP, EXTERNAL_CREDENTIAL_FORM` | **PASS** |
| 10 | External OTP harvesting | THREAT (`>=70`) | `100` | `CREDENTIAL_HARVESTING_OTP, EXTERNAL_CREDENTIAL_FORM` | **PASS** |
| 11 | Fake Amazon login page | THREAT (`>=70`) | `100` | `RISKY_TLD, CREDENTIAL_HARVESTING_OTP, EXTERNAL_CREDENTIAL_FORM` | **PASS** |
| 12 | Amazon typosquatting | THREAT (`>=70`) | `90` | `RISKY_TLD, BRAND_TYPOSQUAT` | **PASS** |
| 13 | Fake Microsoft support | THREAT (`>=70`) | `100` | `RISKY_TLD, TECH_SUPPORT_EXTORTION, REMOTE_ACCESS_SUPPORT_SCAM` | **PASS** |
| 14 | Remote-access scam instructions | THREAT (`>=70`) | `100` | `RISKY_TLD, CREDENTIAL_HARVESTING_OTP, REMOTE_ACCESS_SUPPORT_SCAM` | **PASS** |
| 15 | Malicious APK download page | THREAT (`>=70`) | `100` | `RISKY_TLD, TECH_SUPPORT_EXTORTION, REMOTE_ACCESS_SUPPORT_SCAM, SUSPICIOUS_EXECUTABLE_DOWNLOAD` | **PASS** |
| 16 | Fake banking application installation | THREAT (`>=70`) | `100` | `RISKY_TLD, BRAND_TYPOSQUAT, KYC_ACCOUNT_SUSPENSION_PHISH, SUSPICIOUS_EXECUTABLE_DOWNLOAD` | **PASS** |

---

## 2. Full Test Suite Execution

- **Node.js Suites:** `53 / 53` passed (`0` failed, `487.12 ms`).
- **Python ML Suite:** `18 / 18` passed (`OK` in `1.076s`).

---

## 3. Honest Assessment

**FINAL STATUS: `SHADOW TEST READY`** (for the deterministic `inspect-website` engine & `website-content-model` shadow logging; **`NEEDS MORE DATA`** before certifying ML `FPR <= 0.10%` on live crawled HTML+DOM websites).
