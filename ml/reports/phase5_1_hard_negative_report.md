# ScamShield Phase 5.1 — Hard-Negative Evaluation Report

**Date:** 2026-11-26  
**Model:** `website-content-model-v1.1.0` (`Structured_RandomForest`, `production_active: false`)

---

## 1. Realistic Hard-Negative Regression Suite (`test_phase5_1_website_model.py`)

All 8 hard-negative and adversarial cases in `test_v5_1_shadow_mode_and_hard_negatives` passed without any unconditional brand whitelists:

| Scenario | Test Case | Expected | Observed |
|---|---|---|---|
| **Legitimate long URL** | `https://www.amazon.in/dp/B09G9FPGTN?ref_=nav_signin&qid=1700000000&sr=8-1` | `legitimate` | `legitimate` (PASS) |
| **Nested HTTPS + sensitive KYC form** | `https://payments.checkout.razorpay.com/v1/kyc/pan-verification` | `legitimate` | `legitimate` (PASS) |
| **OAuth redirect** | `https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=...` | `legitimate` | `legitimate` (PASS) |
| **Scam-awareness article** | `https://www.irctc.co.in/nget/enquiry/alerts-fraud-awareness` | `legitimate` | `legitimate` (PASS) |
| **Banking login page** | `https://netbanking.hdfcbank.com/netbanking/` | `legitimate` | `legitimate` (PASS) |
| **Payment gateway checkout** | `https://secure.paytmpayments.com/theia/api/v1/showPaymentPage` | `legitimate` | `legitimate` (PASS) |
| **Brand impersonation / typosquat** | `http://amaz0n-security-verify.xyz/login` | `threat` | `threat` (PASS) |
| **Advance-fee lottery scam** | `https://irctc-lucky-draw-winner.club/prize` | `threat` | `threat` (PASS) |

---

## 2. Held-Out Curated HTML+DOM Test Subset (`phase5_1_website_eval.json`)

- **Count:** `25` curated HTML+DOM test samples
- **Legitimate False Positives:** `0 / 17` (`0.00%` FP on hard negatives including Amazon, IRCTC, Paytm, HDFC, SBI, Microsoft, Google, GitHub, Razorpay, scam-awareness articles, and nested KYC/OAuth flows)
- **Subset Accuracy:** `0.80` (all misclassifications in this subset were `scam` vs `phishing` sub-label confusion or borderline curated cases, not legitimate false positives).
