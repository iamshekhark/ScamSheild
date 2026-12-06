# ScamShield — Supabase Email Template & Redirect Report

## 1. Local Templates (`supabase/templates/` & `supabase/config.toml`)
- **Sign-in OTP (`supabase/templates/magic_link_otp.html`):**
  - Subject: `Your ScamShield Sign-in Code`
  - Uses `{{ .Token }}` (no `{{ .ConfirmationURL }}`, no `<a href>` link CTA).
- **Password Recovery OTP (`supabase/templates/recovery.html`):**
  - Subject: `Your ScamShield Password Reset Code`
  - Uses `{{ .Token }}` (no `{{ .ConfirmationURL }}`, no `<a href>` link CTA).

## 2. Hosted Supabase Project (`twrdubnndhgbqlaeeabl`) — Pending Approval
- **Hosted `Reset password` template:** Still defaults to `{{ .ConfirmationURL }}` (sending a reset link to `http://localhost:5173/`). **Requires user approval & update in Supabase Dashboard → Authentication → Emails → Reset password.**
- **Hosted `Magic link or OTP` template:** Ensure it uses `magic_link_otp.html` (`Your ScamShield Sign-in Code`), not `recovery.html`.
- **Site URL & Redirect URLs:** `http://localhost:5173/` is currently the redirect destination. No production frontend domain was found in `render.yaml` or `dashboard/`; confirm the deployed frontend URL before updating **Site URL**.
