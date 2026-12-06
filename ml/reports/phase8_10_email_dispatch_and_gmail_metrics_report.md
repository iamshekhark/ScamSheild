# Phase 8.10 — Email Dispatch & Gmail Dashboard Metrics Report

**Assessment:** **VERIFIED LOCALLY** (Live transactional email delivery and live Supabase Edge Function deployment were not executed due to missing mail provider secrets and the no-production-deployment restriction).

---

## 1. Root Cause of Verification Email Dispatch Failure
1. **Missing Server-Side Mail Provider Configuration**: Inspecting `supabase secrets list --remote=twrdubnndhgbqlaeeabl` confirmed that while `MAIL_SERVICE_API_KEY` is set, **neither `MAIL_SERVICE_URL` nor `RESEND_API_KEY` (nor `FROM_EMAIL`) is configured** in Supabase Edge Function secrets.
2. **Generic Error Masking**: The previously deployed `request-email-verification` function returned a generic `502 Failed to dispatch verification email. Please verify mail configuration or try again shortly.` without distinguishing missing provider config, invalid credentials, sender rejection, or provider timeout.
3. **Undelivered Challenge Cleanup**: Failed dispatches previously left a `consumed_at`-marked row in `email_verification_challenges` that still counted toward the 15-minute request rate limit; `request-email-verification` now deletes the undelivered challenge row by `id` when dispatch fails.

## 2. Exact Missing or Incorrect Configuration
- Missing in Supabase Edge Function secrets (`twrdubnndhgbqlaeeabl`):
  - Option A (Resend): `RESEND_API_KEY` and `FROM_EMAIL` (with a verified sender domain)
  - Option B (Mail Service): `MAIL_SERVICE_URL` (in addition to existing `MAIL_SERVICE_API_KEY`)

## 3. Provider Response Status (Redacted)
- `supabase/functions/_shared/emailSender.ts` hits the `else` branch (`Neither MAIL_SERVICE_URL nor RESEND_API_KEY is configured on the server. Transactional email dispatch blocked.`), causing `request-email-verification` to fail closed (HTTP `503` `EMAIL_PROVIDER_NOT_CONFIGURED` in the updated local implementation; HTTP `502` generic error in the currently deployed version).

## 4. Real Email Delivery vs Mocked Testing
- **Mocked / local harness only**: Real email delivery was **not** tested because no live mail provider secret (`RESEND_API_KEY` or `MAIL_SERVICE_URL`) is configured on Supabase and production secrets/deployments were not modified.

## 5. Explanation for the 128 vs 127 Discrepancy
- In `dashboard/src/components/EmailProtection.tsx`, the 4 KPI cards previously computed:
  - `totalScanned = providerScans.length` (`128`)
  - `criticalCount`: `risk_score >= 75` (`0`)
  - `highCount`: `50 <= risk_score < 75` (`0`)
  - `safeCount`: `risk_score < 25` (`127`)
- Any analyzed email with `25 <= risk_score < 50` (low-medium risk) or `risk_score == null` / non-numeric / unknown classification was **omitted from all 3 category cards** while still counted in `totalScanned` (`128`), causing `0 + 0 + 127 = 127 != 128`.
- **Fix**: Created `dashboard/src/utils/emailMetrics.ts` (`computeEmailDashboardMetrics`) to deduplicate by `provider_message_id`, exclude failed/pending scans from `totalAnalyzed`, never classify unknown/null emails as Safe, and add an **Other / Unclassified** card so `criticalCount + highCount + safeCount + otherUnclassifiedCount === totalAnalyzed` always holds.

## 6. Files Changed
- `supabase/functions/_shared/emailSender.ts`
- `supabase/functions/request-email-verification/index.ts`
- `dashboard/src/utils/emailMetrics.ts` (new)
- `dashboard/src/components/EmailProtection.tsx`
- `tests/phase8_10_email_dispatch_and_metrics.test.js` (new)

## 7. Database or Migration Requirements
- None. No schema changes or database migrations are required.

## 8. Tests Executed & Exact Results
- `node --test tests/phase8_10_email_dispatch_and_metrics.test.js tests/phase8_9_email_dashboard_fix.test.js tests/email_otp.test.js`: **5 passed, 0 failed**.
- `npm --prefix dashboard run build` (`tsc && vite build`): **Passed** (142 modules transformed, 0 TypeScript errors).

## 9. Remaining Deployment Requirements
1. Configure either `RESEND_API_KEY` + `FROM_EMAIL` or `MAIL_SERVICE_URL` (+ existing `MAIL_SERVICE_API_KEY`) in Supabase Edge Function secrets.
2. Redeploy `request-email-verification` and `verify-email-code` to Supabase (`twrdubnndhgbqlaeeabl`).
3. Deploy the updated Vite dashboard bundle (`dashboard/dist`).
