# ScamShield Phase 6.2 — Frontend Request Audit

**Date:** 2026-11-26  
**Audited Files:** `dashboard/src/components/PaymentVerification.tsx`, `dashboard/src/lib/supabase.ts`

---

## 1. Traced Frontend Request

- **Function Name:** `verify-payment-verification` (invoked via `supabase.functions.invoke("verify-payment-verification", { body })`).
- **Invocation URL:** `https://twrdubnndhgbqlaeeabl.supabase.co/functions/v1/verify-payment-verification`
- **Method:** `POST` (preceded by browser CORS `OPTIONS` preflight).
- **Headers:** `Authorization: Bearer <user_jwt>`, `apikey: <VITE_SUPABASE_ANON_KEY>`, `Content-Type: application/json`.
- **Root Cause of `"Failed to send a request to the Edge Function"`:**
  - Live `OPTIONS` probe returned `404 {"code":"NOT_FOUND","message":"Requested function was not found"}` because `verify-payment-verification` is **not deployed** to `twrdubnndhgbqlaeeabl` (unlike `verify-payment-risk`, which returned `204`).
  - When `OPTIONS` returns `404` without CORS headers, `@supabase/supabase-js` throws `FunctionsFetchError: "Failed to send a request to the Edge Function"`.

---

## 2. Frontend Repair Applied (`PaymentVerification.tsx`)

- Added `getVerifiedCloudSession()` pre-check before invoking `verify-payment-verification` so missing/expired sessions return `AUTH_REQUIRED` immediately.
- Added `classifyEdgeFunctionError()` mapping `FunctionsFetchError` / `404` → `FUNCTION_NOT_FOUND` (`VERIFICATION_UNAVAILABLE`), `401` → `AUTH_REQUIRED`, `429` → `RATE_LIMITED`, `400` → `INVALID_REQUEST`, `500` → `INTERNAL_ERROR`.
