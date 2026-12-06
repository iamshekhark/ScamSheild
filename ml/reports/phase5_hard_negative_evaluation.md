# ScamShield Phase 5 — Hard-Negative Evaluation Report

**Date:** 2026-11-26  
**Scope:** Legitimate high-friction portals & brand-impersonation regression checks (`ml/tests/test_phase5_website_model.py`, `ml/tests/test_ml_pipeline.py`)

---

## 1. Hard-Negative Coverage

Phase 5 specifically includes legitimate websites that contain words or form fields commonly misclassified by naive keyword or form-presence heuristics:

| Portal / Brand | Triggering Surface | Expected Verdict | Observed Result |
|---|---|---|---|
| Amazon (`https://www.amazon.in/`) | E-commerce login, cart, sign-in | `legitimate` | `legitimate` (PASS) |
| IRCTC (`https://www.irctc.co.in/`) | `"Aadhaar Verified"`, `"Convenience Fee"`, `"Congratulations"` | `legitimate` | `legitimate` (PASS) |
| Paytm Payment Gateway (`https://secure.paytmpayments.com/`) | `"Debit card number"`, `"CVV"`, `"enter OTP"`, `has_card_input=True`, `has_otp_input=True` | `legitimate` | `legitimate` (PASS) |
| HDFC Bank (`https://netbanking.hdfcbank.com/netbanking/`) | Banking login + `"never asks for OTP or PIN"` negation | `legitimate` | `legitimate` (in corpus/splits) |
| SBI (`https://retail.onlinesbi.sbi/retail/login.htm`) | Netbanking login + anti-phishing warning | `legitimate` | `legitimate` (in corpus/splits) |
| Razorpay (`https://api.razorpay.com/v1/checkout/public`) | Checkout CVV/OTP/UPI fields | `legitimate` | `legitimate` (in corpus/splits) |
| Microsoft (`https://login.microsoftonline.com/...`) | OAuth password + OTP | `legitimate` | `legitimate` (in corpus/splits) |
| Google (`https://accounts.google.com/signin`) | Sign-in + 2-Step Verification | `legitimate` | `legitimate` (in corpus/splits) |
| GitHub (`https://github.com/login`) | Password + 2FA | `legitimate` | `legitimate` (in corpus/splits) |

## 2. Adversarial Impersonation Regression Check

- `http://amaz0n-security-verify.xyz/login` (typosquatted domain, non-HTTPS `is_https=False`, `external_form_action=True`, `has_password_input=True`, `has_card_input=True`, `has_otp_input=True`, `"Amazon Suspended"`):
  - Verified in `test_website_model_artifact_and_regression`: classified as `phishing`/`scam` (PASS).

## 3. Limitations

- While all 4 regression assertions in `test_website_model_artifact_and_regression` pass and test-split legitimate FPR is `0/3`, the corpus size (`32` total curated samples across splits) is too small to generalize across unseen web templates without expanding real-world crawled legitimate and malicious web pages (`NEEDS MORE DATA`).
