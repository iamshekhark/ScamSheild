# ScamShield Phase 6.1 — Cashfree Sandbox Verification

**Date:** 2026-11-26

---

## 1. Sandbox Endpoints & Requirements

1. **UPI Beneficiary Verification:** `POST https://sandbox.cashfree.com/verification/upi/penny-drop`
   - Headers: `x-client-id`, `x-client-secret`, `x-api-version: 2024-12-01`
   - Requires `verification_id`, `vpa`, and explicit `user_consent` (`obtained: true`, `type: "EXPLICIT"`, `timestamp`, `purpose`).
   - Sandbox test VPA documented by Cashfree: `success@upi`.
2. **Payment Gateway Payment Lookup:** `GET https://sandbox.cashfree.com/pg/orders/{order_id}/payments`
   - Requires `order_id` created in Cashfree PG (does **not** verify arbitrary third-party UPI transfers).
3. **Settlement Lookup:** `GET https://sandbox.cashfree.com/pg/orders/{order_id}/settlements`
   - Separate from payment status; `SUCCESS` payment never implies `SETTLED`.

---

## 2. Sandbox Credential Status

- `CASHFREE_CLIENT_ID`, `CASHFREE_CLIENT_SECRET`, and `PAYMENT_VERIFICATION_PROVIDER` are **not configured** in the current environment (`False`).
- All Phase 6.1 Cashfree tests ran against simulated sandbox responses (`tests/phase6_1_sandbox_matrix.test.js`), **not** live `sandbox.cashfree.com`.
