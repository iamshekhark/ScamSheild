# ScamShield Phase 6.0 — API Access Requirements & Onboarding

**Date:** 2026-11-26

---

## 1. Required Server-Side Secrets (Supabase Edge Function Secrets)

Never place any of these in `dashboard/` or `extension/`. Provider selection is **explicit** via `PAYMENT_VERIFICATION_PROVIDER`:

### Option A: Cashfree Payments (Primary Candidate)
- `PAYMENT_VERIFICATION_PROVIDER=cashfree`
- `CASHFREE_CLIENT_ID`
- `CASHFREE_CLIENT_SECRET`
- `CASHFREE_ENV` (`sandbox` or `production`)
- `CASHFREE_API_VERSION` (`2024-12-01`)

**Commercial / Product Prerequisites:**
- Cashfree Merchant Account onboarding & KYC approval.
- Explicit activation of **Verification Suite (Secure ID)** for `/verification/upi/penny-drop`.
- Activation of **Payment Gateway** for `/pg/orders/{order_id}/payments` and `/pg/orders/{order_id}/settlements`.
- Mandatory explicit customer consent capture (`user_consent`).

### Option B: Razorpay (Alternative)
- `PAYMENT_VERIFICATION_PROVIDER=razorpay`
- `RAZORPAY_KEY_ID`
- `RAZORPAY_KEY_SECRET`
- `RAZORPAY_WEBHOOK_SECRET`

**Commercial / Product Prerequisites:**
- Razorpay Merchant Account KYC approval.
- Product enablement for VPA validation (`/v1/payments/validate/vpa`) and/or **RazorpayX Fund Account Validation** (`/v1/fund_accounts/validations`) plus **Settlements / Route** permissions.

---

## 2. Current Environment Status

- `PAYMENT_VERIFICATION_PROVIDER` is **not set** in Supabase Edge Function secrets.
- No Cashfree or Razorpay API keys are configured.
- The backend and dashboard accurately report `NOT CONFIGURED` / `UNVERIFIED` without switching providers or fabricating verification results.
