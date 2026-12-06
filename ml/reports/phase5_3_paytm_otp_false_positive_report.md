# ScamShield Phase 5.3 — Paytm OTP False Positive Report

**Date:** 2026-11-26  
**Target:** `supabase/functions/inspect-website/index.ts` & `supabase/functions/_shared/detectionEngine.ts`

---

## 1. Root Cause Trace

- **Input:** `https://secure.paytmpayments.com/theia/api/v1/showPaymentPage` with same-origin form `<form action='/theia/pay'>` and body `"Debit Card Number, CVV. Enter OTP sent to your mobile."`
- **Previous Behaviour (`90/100 — CRITICAL RISK`):**
  1. `inspect-website/index.ts` passed `${parsed.title}\n${parsed.bodyText}` directly to `analyzeTextAndEmailIntelligence(...)`.
  2. Line 379 of `_shared/detectionEngine.ts` matched `/(?:share|send|enter|provide|tell|reply\s+with)\b.{0,30}\b(?:otp|...)/i` on `"Enter OTP"` and emitted `CREDENTIAL_HARVESTING_OTP` (`severity: "critical"`, `confidence: 0.95`).
  3. `inspect-website/index.ts` promoted every `high`/`critical` `textIntel` indicator unconditionally, raising the deterministic floor to `90/100`.
- **Why SMS/Email Rules Differ from Websites:** An SMS or email demanding `"Enter OTP"` is inherently suspicious, whereas a same-origin HTTPS payment gateway checkout or bank 3DS/login page legitimately asks the user to enter an OTP on its own form.

---

## 2. Contextual Fix (No Brand Whitelist)

In `supabase/functions/inspect-website/index.ts`, `CREDENTIAL_HARVESTING_OTP` is now **only** promoted when at least one risky context signal is present:
1. Non-HTTPS origin (`!isHttps`), OR
2. Cross-domain form submission (`parsed.externalFormHosts.length > 0`), OR
3. Suspicious URL indicator (`urlIntel.indicators.length > 0`), OR
4. Co-occurring high/critical threat text (`hasHighRiskTextContext`), OR
5. Chat/support disclosure demand (`share|send|tell|reply with` OTP, or Hinglish `otp share karo|otp batao|otp bhejo`).

---

## 3. Verified Before / After

| Case | Before | After | Triggered Rules (After) |
|---|---|---|---|
| **Paytm same-origin OTP checkout** | `90/100` (`CRITICAL RISK`) | **`0/100` (`SAFE SIGNALS DETECTED`)** | None |
| **Legitimate bank OTP authentication** | `0/100` (with negation) / `90` (without) | **`0/100` (`SAFE SIGNALS DETECTED`)** | None |
| **Fake Paytm OTP collection** | `100/100` | **`100/100` (`CRITICAL RISK`)** | `RISKY_TLD, BRAND_TYPOSQUAT, CREDENTIAL_HARVESTING_OTP, EXTERNAL_CREDENTIAL_FORM` |
| **External OTP harvesting** | `100/100` | **`100/100` (`CRITICAL RISK`)** | `CREDENTIAL_HARVESTING_OTP, EXTERNAL_CREDENTIAL_FORM` |
