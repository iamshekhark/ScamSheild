# Phase 8.11 — Email Dispatch & Gemini 503 Resilience Report

**Final Status:** **VERIFIED LOCALLY** (Live email delivery and live Gemini Stage B calls were not executed in production; no production deployment or migration was performed).

---

## 1. Email Protection KPI Cards
- Made the 5 KPI cards in `dashboard/src/components/EmailProtection.tsx` (`Analyzed`, `Critical Phishing`, `High-Risk Extortion`, `Safe & Legitimate`, `Other / Unclassified`) **compact and single-row** (`repeat(auto-fit, minmax(150px, 1fr))`, `10px 12px` padding) and **interactive** (`aria-pressed`, clicking any category card filters the scanned emails table below).

## 2. Root Cause of Verification Email Dispatch Failure & Configuration Requirements
- **Root Cause:** `supabase secrets list --remote=twrdubnndhgbqlaeeabl` showed `MAIL_SERVICE_API_KEY` is set, while **`MAIL_SERVICE_URL` and `RESEND_API_KEY` (plus `FROM_EMAIL`) are missing**.
- **Required Provider Configuration (Supabase Edge Function Secrets):**
  - **Resend:** `RESEND_API_KEY` + `FROM_EMAIL` (verified sender domain), **OR**
  - **Mail Service:** `MAIL_SERVICE_URL` + `MAIL_SERVICE_API_KEY`.
- **Standardized Error Codes (`emailSender.ts` & `request-email-verification/index.ts`):**
  - `MAIL_CONFIG_MISSING`, `MAIL_AUTH_FAILED`, `MAIL_PROVIDER_REJECTED`, `MAIL_PROVIDER_UNAVAILABLE`, `MAIL_TIMEOUT`, `MAIL_INTERNAL_ERROR`.
- **Provider Acceptance vs Delivery:** Successful dispatch returns `provider_accepted: true` ("Verification email accepted for delivery by the mail provider. Check your inbox (and spam folder)."). Failed dispatches delete the undelivered `email_verification_challenges` row immediately.

## 3. Gemini Stage B HTTP 503 Resilience
- **Model & Endpoint:** Uses `GEMINI_MODEL` from Supabase secrets via `resolveGeminiConfig()` (endpoint: `https://generativelanguage.googleapis.com/v1beta/models/<model>:generateContent`). Keys are never logged or exposed.
- **Evidence Explaining HTTP 503:** Previously, `callGeminiJsonStage()` in `supabase/functions/_shared/shadowAiReviewer.ts` used `maxAttempts = 2` with **zero backoff delay** on `502`/`503` (immediately retrying in the same millisecond) and did not retry `504` or `429` with `Retry-After`.
- **Retry Behavior Implemented:**
  - `maxAttempts = 3` (1 initial attempt + up to 2 bounded retries) for `503`, `502`, `504`, `429` (non-quota), and transient network/timeout errors.
  - Exponential backoff with jitter (`400ms * 2^(attempt-1) + jitter`, capped at 8s), respecting `Retry-After` headers when present.
  - Permanent errors (`401`/`403` `GEMINI_INVALID_API_KEY`, `404` `GEMINI_MODEL_UNAVAILABLE`, `400` `INVALID_REQUEST`, `GEMINI_INVALID_RESPONSE`, `GEMINI_QUOTA_EXCEEDED`) never retry.
- **Stage A Preservation & Stage B-Only Retry:**
  - When Stage B fails, `reviewShadowObservationWithGemini` returns `review_status: "partial"`, `stage_a_ok: true`, `stage_b_ok: false`, `stage_b_status: "RETRYABLE_FAILURE"` (or `"PERMANENT_FAILURE"`), preserving `independent_assessment` with `model_comparison: null` (never fabricating `AGREEMENT`).
  - `ShadowAiReviewPanel.tsx` displays a **Retry Stage B Only** button that sends `stage_b_only: true` and `existing_stage_a` to `generate-insights` so Stage A is reused without duplicate Gemini requests or duplicate `shadow_ai_reviews` rows.

## 4. Database Changes
- None. No schema changes or migrations were required.

## 5. Verification & Live Status
- `node --test tests/phase8_11_email_gemini_resilience.test.js tests/phase8_10_email_dispatch_and_metrics.test.js tests/phase8_9_email_dashboard_fix.test.js`: **9 passed, 0 failed** (mocked provider responses).
- `npm --prefix dashboard run build`: **Passed** (`tsc && vite build`, 142 modules).
- **Live Verification:** Real email delivery and live Gemini API calls were **not** executed in this session.

## 6. Deployment Requirements
1. Configure `RESEND_API_KEY` + `FROM_EMAIL` (or `MAIL_SERVICE_URL`) in Supabase Edge Function secrets.
2. Redeploy `request-email-verification`, `verify-email-code`, and `generate-insights`.
3. Deploy the updated Vite dashboard bundle.
