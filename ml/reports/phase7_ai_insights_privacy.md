# Phase 7: AI Insights Privacy Report

## Pre-Submission Redaction Pipeline
Implemented in `supabase/functions/_shared/aiInsightsEngine.ts` (`redactSensitiveContent` and `sanitizeAndRedactEvidence`):

1. **Blocked Internal & Raw Fields:**
   - Strips `shadow_model`, `shadow_score`, `shadow_prediction`, `shadow_observations`, `internal_weights`, `raw_html`, `html`, `dom_snapshot`, `screenshot_base64`, `raw_screenshot`, `image_data_url`, `cookies`, `auth_token`, `access_token`, `refresh_token`, `service_role_key`, `payu_salt`, `payu_key`, and `api_key`.
2. **Redacted Sensitive Patterns:**
   - API keys (`AIza...`, `sk-...`) -> `[REDACTED_API_KEY]`
   - Bearer tokens & JWTs -> `[REDACTED_TOKEN]`, `[REDACTED_JWT]`
   - Cookies, session IDs, passwords, PINs -> `[REDACTED_SECRET]`
   - OTPs and UPI/ATM PINs -> `[REDACTED_OTP_PIN]`
   - UPI transaction IDs / UTR / RRN -> `[REDACTED_TX_ID]`
   - 10–18 digit bank/card numbers -> `[REDACTED_NUMBER]`
   - Phone numbers (`+91`, international, spaced/hyphenated) -> `[REDACTED_PHONE]`
   - Email addresses -> `[REDACTED_EMAIL]` (or `[REDACTED_USER]@domain` for email sender context only)
   - HTML/script tags stripped before prompt assembly.

## User Privacy Controls
- `AiInsightsPanel.tsx` displays an explicit privacy notice stating that AI Insights uses **Google Gemini (Free Tier)**, that free-tier usage may be subject to Google's data-use terms, and that sensitive secrets/PII are redacted before submission.
- Raw screenshots are never sent to Gemini by default; only redacted OCR text and structured indicators are submitted.
