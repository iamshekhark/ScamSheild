# ScamShield Phase 8.15 — Secret Readiness (`twrdubnndhgbqlaeeabl`)

**Command:** `npx supabase secrets list --project-ref twrdubnndhgbqlaeeabl --output json` (checked presence only; zero values or digests printed).

| Secret Name | Configured on Hosted Project? | Impact & Notes |
|---|---|---|
| `GEMINI_API_KEY` | **`True` (PRESENT)** | Ready for `generate-insights` & `inspect-website` |
| `SUPABASE_SERVICE_ROLE_KEY` | **`True` (PRESENT)** | Ready for Edge Functions |
| `ALLOWED_ORIGINS` | **`False` (NOT SET)** | `_shared/cors.ts` falls back to localhost + `chrome-extension://`; set `ALLOWED_ORIGINS` if hosting dashboard on a custom domain |
| `PAYU_MERCHANT_KEY` | **`False` (NOT SET)** | `verify-payment-verification` returns `PROVIDER_NOT_CONFIGURED` until set |
| `PAYU_MERCHANT_SALT` | **`False` (NOT SET)** | Required alongside `PAYU_MERCHANT_KEY` for PayU live verification |
| `RESEND_API_KEY` | **`False` (NOT SET)** | Mail-service / Edge Function Resend key not set in Supabase secrets |
