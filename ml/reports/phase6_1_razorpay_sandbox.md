# ScamShield Phase 6.1 — Razorpay Sandbox Verification

**Date:** 2026-11-26

---

## 1. Sandbox Endpoints & Requirements

1. **UPI Beneficiary Verification (RazorpayX):** `POST https://api.razorpay.com/v1/fund_accounts/validations`
   - Requires `RAZORPAY_KEY_ID` (`rzp_test_*`), `RAZORPAY_KEY_SECRET`, and `RAZORPAYX_ACCOUNT_NUMBER`.
   - Returns `UNSUPPORTED` (`RAZORPAYX_NOT_CONFIGURED`) if `RAZORPAYX_ACCOUNT_NUMBER` is absent (avoids deprecated `/v1/payments/validate/vpa`).
2. **Payment Lookup:** `GET https://api.razorpay.com/v1/payments/{id}` (HTTP Basic auth).
3. **Settlement APIs:** `GET https://api.razorpay.com/v1/settlements/{settlement_id}` (and Route `GET /v1/payments/{id}/transfers` kept separate from ordinary payment status).

---

## 2. Sandbox Credential Status

- `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, and `RAZORPAYX_ACCOUNT_NUMBER` are **not configured** (`False`).
- Razorpay tests ran against simulated responses only.
