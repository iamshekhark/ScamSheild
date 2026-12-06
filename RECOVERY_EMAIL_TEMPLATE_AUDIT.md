# ScamShield — Recovery Email Template Audit

## 1. Root Cause Confirmed & Fixed
- `npx supabase config diff` confirmed the hosted project (`twrdubnndhgbqlaeeabl`) previously had:
  - `auth.email.template.magic_link.subject`: `"Your ScamShield Password Recovery Code"` (wrong template pasted into Magic Link)
  - `auth.email.template.recovery.subject`: `"Reset Your Password"` (default `{{ .ConfirmationURL }}` link template)
  - `auth.email.otp_length`: `8`

## 2. Hosted Supabase Configuration Pushed & Verified
Ran `npx supabase config push --yes` followed by `npx supabase config diff` (`"update": 0`):
1. **Magic link or OTP (`auth.email.template.magic_link`):**
   - Subject: `Your ScamShield Sign-in Code`
   - Body: `supabase/templates/magic_link_otp.html` (`{{ .Token }}`, no `{{ .ConfirmationURL }}`)
2. **Reset password (`auth.email.template.recovery`):**
   - Subject: `Your ScamShield Password Reset Code`
   - Body: `supabase/templates/recovery.html` (`{{ .Token }}`, no `{{ .ConfirmationURL }}`)
3. **Additional Redirect URLs (`auth.additional_redirect_urls`):**
   - `["http://localhost:5173/*", "https://localhost:3000/*", "chrome-extension://*"]`
   - `auth.site_url` left unchanged (`http://localhost:3000`); neither OTP template emits a redirect link.
