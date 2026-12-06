# ScamShield Phase 6.0 — Transaction & Settlement Verification Report

**Date:** 2026-11-26  
**Implementation:** `supabase/functions/_shared/paymentVerificationProviders.ts`, `supabase/functions/verify-payment-verification/index.ts`

---

## 1. Transaction & Settlement Contract

- **Transaction Statuses:** `SUCCESS`, `FAILED`, `PENDING`, `NOT_FOUND`, `UNKNOWN`, `UNAVAILABLE`
- **Settlement Statuses:** `SETTLED`, `PENDING`, `ON_HOLD`, `NOT_SETTLED`, `REVERSED`, `NOT_APPLICABLE`, `UNVERIFIED`

---

## 2. Provider Identifier Requirements & Settlement Separation

- **Cashfree:** Requires `provider_order_id` (`GET /pg/orders/{order_id}/payments`, then separately `GET /pg/orders/{order_id}/settlements`). Submitting only a UTR returns `insufficient_information: true`, `transaction_status: "UNKNOWN"`, `settlement_status: "UNVERIFIED"`.
- **Razorpay:** Requires `provider_payment_id` (`GET /v1/payments/{id}`, then separately `GET /v1/settlements/{settlement_id}` if `settlement_id` is present).
- **Strict Separation:** `transaction_status === "SUCCESS"` **never** implies `settlement_status === "SETTLED"`. Without an explicit settlement record from the provider, `settlement_status` remains `PENDING` or `UNVERIFIED`.
