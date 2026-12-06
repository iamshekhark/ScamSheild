# ScamShield — Supabase Deployment Recommendation (`twrdubnndhgbqlaeeabl`)

## Exact Recommended Deployment Order (Once Approved)
1. **Verify Hosted State First (Read-Only Outside Sandbox):**
   - `npx supabase migration list --linked`
   - `npx supabase functions list --project-ref twrdubnndhgbqlaeeabl`
2. **Apply Pending Additive Migrations (in order):**
   - `npx supabase db push` (ensuring `20261020000000` through `20261202000000_phase8_extension_sync.sql` are applied before `extension-sync` / `generate-insights` run).
3. **Deploy Required Edge Functions:**
   - `npx supabase functions deploy extension-sync --project-ref twrdubnndhgbqlaeeabl`
   - `npx supabase functions deploy inspect-website --project-ref twrdubnndhgbqlaeeabl`
   - `npx supabase functions deploy generate-insights --project-ref twrdubnndhgbqlaeeabl`
   - `npx supabase functions deploy verify-payment-verification --project-ref twrdubnndhgbqlaeeabl`
   - (Plus any modified email/payment functions confirmed out-of-date in Step 1).
4. **Update Hosted Auth Email Templates (Supabase Dashboard → Authentication → Emails):**
   - **Magic link or OTP:** `supabase/templates/magic_link_otp.html` (Subject: `Your ScamShield Sign-in Code`)
   - **Reset password:** `supabase/templates/recovery.html` (Subject: `Your ScamShield Password Reset Code`)
5. **Keep All Phase 9 ML Models Inactive:** Do **not** deploy or activate `ml/phase9*` or `url-model-v3.*.0-shadow`.

## Unresolved Blockers (`BLOCKED` / `NEEDS_MANUAL_VERIFICATION`)
- **Offline Sandbox:** Live hosted migration/function state and Supabase CLI auth (`SUPABASE_ACCESS_TOKEN`) cannot be verified in the offline sandbox.
- **Required Secrets Check:** Confirm `GEMINI_API_KEY`, `ALLOWED_ORIGINS`, and `PAYU_MERCHANT_KEY` / `PAYU_MERCHANT_SALT` (if PayU verification is enabled) are set in Supabase Edge Function secrets before deploying `generate-insights` and `verify-payment-verification`.
