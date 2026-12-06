# ScamShield — Supabase Pre-Deployment Inventory (`twrdubnndhgbqlaeeabl`)

**Audit Mode:** Strictly Read-Only (offline sandbox; hosted `supabase functions list` / `migration list` not queried).

## 1. `supabase/functions/` (Untracked / Modified Locally)
- **Untracked / New Functions & Shared Modules:**
  - `supabase/functions/extension-sync/` (`DEPLOY_REQUIRED` — new Phase 8.5 pairing & history sync endpoint)
  - `supabase/functions/verify-payment-verification/` (`DEPLOY_REQUIRED` — new Phase 6 payment verification endpoint)
  - `supabase/functions/_shared/aiInsightsEngine.ts`, `shadowAiReviewer.ts`, `geminiClient.ts`, `detectionEngine.js`
- **Modified Functions & Shared Modules:**
  - `supabase/functions/inspect-website/index.ts` (`DEPLOY_REQUIRED` — Phase 5.10 completeness & confidence separation)
  - `supabase/functions/generate-insights/index.ts` (`DEPLOY_REQUIRED` — Phase 7 Gemini insights & shadow AI review)
  - `supabase/functions/analyze-scam/`, `disconnect-email-account/`, `request-email-verification/`, `resend-email-verification/`, `scan-email/`, `start-email-oauth/`, `sync-email-account/`, `verify-email-code/`, `verify-payment-risk/` (`NEEDS_MANUAL_VERIFICATION` against hosted versions; `request-email-verification` was previously deployed in Phase 8.13)
  - `supabase/functions/_shared/cors.ts`, `crypto.ts`, `detectionEngine.ts`, `emailSender.ts`, `emailTemplates.ts`, `paymentVerificationProviders.ts`

## 2. `supabase/migrations/` (10 Migrations Total)
- **Tracked Applied/Baseline (2026-10-18 – 2026-10-19):** `init_scamshield_schema`, `email_integration_alerts`, `payment_scam_verification`, `secure_oauth_flow` (`NEEDS_MANUAL_VERIFICATION`).
- **Pending / Uncommitted Locally (`A` / `??` in `git status`):**
  - `20261020000000_phase2_security_hardening.sql`
  - `20261021000000_phase3_mailbox_sync_cursor.sql`
  - `20261125000000_email_batch_scanning.sql`
  - `20261126000000_phase5_4_shadow_observation.sql`
  - `20261127000000_phase7_1_shadow_ai_reviews.sql`
  - `20261202000000_phase8_extension_sync.sql`

## 3. `extension/` & `dashboard/` (Non-Supabase Artifacts)
- `extension/` (`rules.js`, `background.js`, `popup.*`, `ml_inference.js`, `models/*`): `NOT_REQUIRED` for Supabase deploy (Chrome extension bundle).
- `dashboard/` (`AuthModal.tsx`, `WebsiteInspector.tsx`, `ShadowEvaluation.tsx`, `EmailProtection.tsx`, etc.): `NOT_REQUIRED` for Supabase deploy (static Vite frontend).
- `supabase/templates/` (`magic_link_otp.html`, `recovery.html`): `NEEDS_MANUAL_VERIFICATION` (must be pasted in Supabase Dashboard → Authentication → Emails).
