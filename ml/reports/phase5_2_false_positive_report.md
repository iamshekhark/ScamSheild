# ScamShield Phase 5.2 — False-Positive Analysis Report

**Date:** 2026-11-26  
**Scope:** Amazon, IRCTC, Paytm, HDFC, SBI, Microsoft, Google, GitHub, Razorpay (across both `inspect-website` rules and `website-content-model-v1.1.0`)

---

## 1. Observed False Positives & Exact Scoring Evidence

| System | Portal / URL | Verdict / Score | Exact Triggering Evidence |
|---|---|---|---|
| **`inspect-website` (Mode B & C)** | `https://secure.paytmpayments.com/theia/api/v1/showPaymentPage` | **`CRITICAL RISK` (`score = 90`)** | `analyzeTextAndEmailIntelligence` matched `"Enter OTP sent to your mobile."` -> `CREDENTIAL_HARVESTING_OTP` (`severity: "high"`), scoring `90` even though the form is same-origin HTTPS without coercion. |
| **`website-content-model-v1.1.0`** | `https://www.amazon.in/gp/bestsellers` (`human_review_queue`) | **`threat` (`prob = 1.0`)** | `Structured_RandomForest` only uses the 24 structured features; URL-only record had a non-root path (`/gp/bestsellers`) with `body_text=""`, matching `phishing_urls.json` path-length statistics rather than `tranco_top_1m` root URLs. |
| **`website-content-model-v1.1.0`** | `https://administracionelectronica.gob.es/` (`tranco_top_1m`) | **`threat` (`prob = 1.0`)** | Long domain/hostname feature distribution in `Structured_RandomForest` without TF-IDF n-gram context. |

---

## 2. Portals Passing Without False Positives (Mode C & `v1.1.0` Hard-Negative Suite)

- **Amazon** (Homepage, Product, Checkout), **IRCTC** (Booking & Fraud Awareness), **HDFC NetBanking**, **SBI Personal Banking**, **Microsoft OAuth**, **Google Sign-In**, **GitHub Login**, and **Razorpay Checkout** all scored **`0` (`SAFE SIGNALS DETECTED`)** in `inspect-website` Mode C and passed `test_v5_1_shadow_mode_and_hard_negatives` without unconditional brand whitelists.
- **Recommended Non-Whitelist Fix (for future phase):** In `inspect-website/index.ts`, require co-occurring risk context (e.g., `externalFormHosts.length > 0`, `!is_https`, or coercion/urgency indicators) before promoting `CREDENTIAL_HARVESTING_OTP` from `analyzeTextAndEmailIntelligence` on same-origin HTTPS checkout pages.
