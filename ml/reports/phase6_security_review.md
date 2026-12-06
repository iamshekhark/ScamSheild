# ScamShield Phase 6.0 — Security & Privacy Review

**Date:** 2026-11-26

---

## 1. Security Controls Verified

- **Server-Side Secrets Only:** All Cashfree (`CASHFREE_CLIENT_ID`, `CASHFREE_CLIENT_SECRET`) and Razorpay (`RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET`) credentials are read solely inside Supabase Edge Functions (`Deno.env.get`). Verified absent from `dashboard/src/` and `extension/`.
- **Authentication & Rate Limiting:** `verify-payment-verification` enforces `getAuthenticatedUser(req)` and per-user sliding-window rate limiting (`20` req/min) for user actions.
- **Webhook Security:**
  - **Cashfree:** Verifies `x-webhook-signature` (constant-time HMAC-SHA256 Base64 over `timestamp + rawBody`) and rejects timestamps older/newer than `300s` (anti-replay).
  - **Razorpay:** Verifies `x-razorpay-signature` (constant-time HMAC-SHA256 Hex over `rawBody`) and checks event timestamp window (`300s`).
  - **Idempotent Deduplication:** Upserts into `public.payment_provider_events` with `onConflict: "provider,provider_event_id", ignoreDuplicates: true`.
- **RLS Preserved:** Existing `20261019000000_payment_scam_verification.sql` RLS policies remain intact (`payment_provider_events` denies all client access).
- **Zero Credential Collection:** Never collects UPI PINs, bank passwords, or OTPs; never scrapes bank apps; never initiates payments.
