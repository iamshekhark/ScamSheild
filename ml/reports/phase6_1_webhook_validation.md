# ScamShield Phase 6.1 — Webhook Validation Report

**Date:** 2026-11-26

---

## 1. Verified Webhook Controls

- **Cashfree:** Constant-time HMAC-SHA256 Base64 verification of `x-webhook-timestamp + rawBody` against `CASHFREE_CLIENT_SECRET`, with `300s` replay window validation.
- **Razorpay:** Constant-time HMAC-SHA256 Hex verification of `rawBody` against `RAZORPAY_WEBHOOK_SECRET`, with `300s` `created_at` window validation.
- **Idempotency & Replay Prevention:** `verify-payment-verification/index.ts` upserts into `public.payment_provider_events` with `onConflict: "provider,provider_event_id", ignoreDuplicates: true`.
- **Simulated Matrix Results:** Invalid signatures (`INVALID_SIGNATURE`), stale timestamps (`STALE_OR_INVALID_TIMESTAMP`), and duplicate event IDs are rejected/deduplicated cleanly.
