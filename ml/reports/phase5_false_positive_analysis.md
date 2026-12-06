# ScamShield Phase 5 — False Positive Analysis

**Date:** 2026-11-26  
**Scope:** Root causes and mitigations for historical ScamShield false positives on legitimate Indian & global portals

---

## 1. Historical False Positive Patterns Addressed

1. **IRCTC (`https://www.irctc.co.in/`) — `PRIZE_ADVANCE_FEE`**:
   - **Cause:** Co-occurrence of celebratory words (`"congratulations"` / `"winning"`) and booking/convenience fee text (`"convenience fee"`, `"charges"`) anywhere on the page without verifying causal proximity between a promised prize and an advance release fee.
   - **Mitigation:** `PRIZE_FEE_RE` in `ml/website_model/features.py` requires proximity (`{0,100}` chars) between prize/lottery terms and payment/fee terms, alongside existing contextual rules in `supabase/functions/_shared/detectionEngine.ts` (verified by `tests/rules.test.js`).
2. **Paytm / Razorpay / HDFC / SBI (`has_card_input`, `has_otp_input`, `has_password_input`)**:
   - **Cause:** Legitimate payment gateways and banks request passwords, CVVs, or OTPs over HTTPS on same-origin forms (`external_form_action=False`) and include anti-phishing advisories (`"never share your OTP or PIN"`).
   - **Mitigation:** `extract_website_structured_features` explicitly models `external_form_action`, `is_https`, and `negation_guard` (`NEGATION_RE`) as separate features so legitimate same-origin HTTPS checkouts and security advisories are not penalized solely for having login/OTP/card inputs or security keywords.
3. **Cross-Channel Contamination**:
   - **Cause:** Applying email/SMS-trained models (which treat `"verify"`, `"OTP"`, `"urgent"` in short messages as strong spam/phishing signals) directly to rich HTML pages.
   - **Mitigation:** `website-content-model-v1.0.0` is isolated under `task: "website_content"` with website-specific DOM/structural features, leaving existing `email` and `url` models untouched.

---

## 2. Measured False Positive Metrics

- **Website Content Model (`phase5_website_eval.json`):** `0/3` legitimate test pages flagged (`FPR = 0.00%`, `95% Wilson UCB = 56.15%`).
- **Node Rule Engine (`tests/rules.test.js`, `tests/auto_website_protection.test.js`):** All existing regression tests pass (`49/49` Node tests passing).
