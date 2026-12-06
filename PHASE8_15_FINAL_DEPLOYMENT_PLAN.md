# ScamShield Phase 8.15 — Final Deployment Plan (`twrdubnndhgbqlaeeabl`)

**Final Status:** `HOSTED_STATE_VERIFIED`

## 1. Current Hosted State Summary
- **Migrations:** All **10/10** local migrations are **already applied** on `twrdubnndhgbqlaeeabl` (`0` pending).
- **Edge Functions:** All **23/23** local Edge Functions are **already deployed and `ACTIVE`** on `twrdubnndhgbqlaeeabl`.
- **Secrets:** `GEMINI_API_KEY` and `SUPABASE_SERVICE_ROLE_KEY` are configured; `ALLOWED_ORIGINS`, `PAYU_MERCHANT_KEY`, `PAYU_MERCHANT_SALT`, and `RESEND_API_KEY` are not set.
- **Local Docker (`supabase status`):** Docker Desktop is not running locally (`StatusDbInspectError`), which only affects local containers, not the linked hosted project.

## 2. Exact Commands After Approval (Only If Needed)
1. **Database Migrations:** No `db push` needed (`0` pending).
2. **Optional Function Redeploy (only for functions edited after last deploy):**
   ```powershell
   npx supabase functions deploy extension-sync inspect-website generate-insights verify-payment-verification --project-ref twrdubnndhgbqlaeeabl
   ```
3. **Optional Secrets (only if enabling custom web origin or PayU live verification):**
   ```powershell
   npx supabase secrets set ALLOWED_ORIGINS="https://your-dashboard-domain.example" --project-ref twrdubnndhgbqlaeeabl
   ```
4. **Hosted Auth Email Templates (Supabase Dashboard → Authentication → Emails):**
   - **Magic link or OTP** → `supabase/templates/magic_link_otp.html` (Subject: `Your ScamShield Sign-in Code`)
   - **Reset password** → `supabase/templates/recovery.html` (Subject: `Your ScamShield Password Reset Code`)
5. **Phase 9 ML Isolation:** Keep all Phase 9 ML models inactive (`active_version: null`, `production_active: false`).
