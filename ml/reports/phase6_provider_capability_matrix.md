# ScamShield Phase 6.0 — Provider Capability Matrix

**Date:** 2026-11-26  
**Sources:** Official Cashfree (`docs.cashfree.com`), Razorpay (`razorpay.com/docs`), and NPCI (`npci.org.in`) documentation.

---

## 1. Provider Comparison Matrix

| Capability | Cashfree Payments (Primary Candidate) | Razorpay (Alternative) | NPCI Direct |
|---|---|---|---|
| **UPI Beneficiary / VPA Verify** | **Verification Suite / Secure ID:** `POST /verification/upi/penny-drop` (`sandbox.cashfree.com` / `api.cashfree.com`) | `POST /v1/payments/validate/vpa` or **RazorpayX Fund Account Validation** (`POST /v1/contacts`, `/v1/fund_accounts`, `/v1/fund_accounts/validations`) | Requires PSP Bank / TPAP Sponsor Bank agreement; not directly available to standalone apps |
| **Auth Method** | `x-client-id`, `x-client-secret`, `x-api-version` headers | HTTP Basic (`RAZORPAY_KEY_ID:RAZORPAY_KEY_SECRET`) | Mutual TLS + Sponsor Bank + CISA/QSA audit |
| **Beneficiary Consent** | Mandatory `user_consent` object (`obtained`, `type: "EXPLICIT"`, `timestamp`, `purpose`) | Merchant-side consent/KYC obligations under RazorpayX | Explicit user consent required by NPCI circulars |
| **Transaction Lookup** | `GET /pg/orders/{order_id}/payments` (requires `order_id`, NOT arbitrary UTR) | `GET /v1/payments/{id}` (requires `payment_id`, NOT arbitrary UTR) | UDIR / PSP switch (restricted to member banks) |
| **Settlement Verification** | `GET /pg/orders/{order_id}/settlements` (`OrderSettlementEntity`) | `GET /v1/settlements/{id}` or Route `GET /v1/payments/{id}/transfers` (`settlement_status`) | Bank settlement files only |
| **Webhook Signature** | `x-webhook-signature` = Base64(HMAC-SHA256(`x-webhook-timestamp + rawBody`, `client_secret`)) | `X-Razorpay-Signature` = Hex(HMAC-SHA256(`rawBody`, `webhook_secret`)) | N/A |
| **Sandbox Access** | `sandbox.cashfree.com` with test VPAs (`success@upi`) | Razorpay Test Mode (`rzp_test_*`) | Sponsor bank UAT + NPCI staging certification |
| **Production Prerequisites** | Merchant KYC + **Verification Suite / Secure ID** + PG activation | Merchant KYC + VPA validation / **RazorpayX** product approval | Regulated PSP Bank sponsorship + CISA/QSA + CERT-In VAPT + NPCI sign-off |

---

## 2. NPCI Direct Integration Assessment

Direct NPCI UPI switch integration is **not realistically available** to ScamShield as a standalone application: only regulated banks can be PSP members, and non-bank TPAPs require formal Sponsor PSP Bank agreements, CISA/QSA security audits, CERT-In VAPT clearances, and NPCI certification. Using **Cashfree** (primary) or **Razorpay** (alternative) via explicit server-side adapter selection is the viable, compliant path.
