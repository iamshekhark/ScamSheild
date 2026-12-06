# ScamShield — Auth OTP Root Cause Report

## 1. Observed Issue
- Reset Password UI (`AuthModal.tsx`) prompts: *"Enter your registered email to receive a password recovery code."*
- Hosted Supabase (`twrdubnndhgbqlaeeabl`) instead sends:
  - Subject: `Reset Password`
  - Body: `Reset Password` link (`/auth/v1/verify?token=...&type=recovery` redirecting to `http://localhost:5173/`)

## 2. Exact Root Causes Identified
1. **Hosted Supabase `Reset password` Template Still Uses Default Link Template:**
   - `AuthModal.tsx` calls `client.auth.resetPasswordForEmail(cleanEmail)` and `client.auth.verifyOtp({ email: cleanEmail, token, type: "recovery" })`.
   - However, hosted Supabase **Authentication → Emails → Reset password** on project `twrdubnndhgbqlaeeabl` still contains Supabase's default `{{ .ConfirmationURL }}` template (and earlier `recovery.html` had been pasted into **Magic link or OTP** instead of **Reset password**).
2. **Hosted `Site URL` Set to `http://localhost:5173/`:**
   - Because `Reset password` uses `{{ .ConfirmationURL }}`, Supabase appends `redirect_to` from the project's **URL Configuration → Site URL** (`http://localhost:5173/`).
   - No deployed production frontend URL is recorded in `render.yaml`, `dashboard/src/`, or `supabase/functions/` (`ALLOWED_ORIGINS` is also unset on hosted Edge Functions).
3. **OTP Length & Local Mock Note:**
   - Hosted Supabase Auth generates 8-digit OTP tokens (`{{ .Token }}`). `AuthModal.tsx` supports 6–8 digits (`/^\d{6,8}$/`).
   - `LocalMockClient.auth.verifyOtp` (`dashboard/src/lib/supabase.ts:515-537`, offline fallback only) does not enforce `email` vs `recovery` OTP type separation locally.

## 3. Proposed Production Changes (Awaiting User Approval)
1. **Supabase Dashboard → Authentication → Emails → Magic link or OTP:**
   - Subject: `Your ScamShield Sign-in Code`
   - Body: `supabase/templates/magic_link_otp.html` (`{{ .Token }}`, no `{{ .ConfirmationURL }}`)
2. **Supabase Dashboard → Authentication → Emails → Reset password:**
   - Subject: `Your ScamShield Password Reset Code`
   - Body: `supabase/templates/recovery.html` (`{{ .Token }}`, no `{{ .ConfirmationURL }}`)
3. **Supabase Dashboard → Authentication → URL Configuration:**
   - Replace `Site URL` (`http://localhost:5173/`) with your confirmed deployed ScamShield frontend URL, and keep `http://localhost:5173/*` only in `Redirect URLs` for local dev.
