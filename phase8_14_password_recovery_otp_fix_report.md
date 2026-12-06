# ScamShield Phase 8.14 — Password Recovery OTP & Copy Code Report

**Final Assessment:** `PARTIALLY VERIFIED` (Local unit/static tests and production TypeScript/Vite build verified; hosted Supabase **Reset password** template still requires manual paste in Supabase Dashboard as production Auth config was not modified without approval).

---

## 1. Root Cause of the Magic-Link Behavior
- In the hosted Supabase project (`twrdubnndhgbqlaeeabl`), **Authentication → Emails → Reset password** remained on Supabase's default link-based template (`Follow this link to reset the password for your user: Reset Password`), while the custom OTP template had previously been pasted into **Magic link or OTP** instead of **Reset password**.
- Locally, `supabase/config.toml` also lacked `[auth.email.template.recovery]` and `[auth.email.template.magic_link]` entries pointing to `supabase/templates/recovery.html` and `supabase/templates/magic_link_otp.html`.
- In the frontend, `AuthModal.tsx` still contained `"Send Recovery Code"` instead of `"Send Password Reset Code"`, leftover `"reset link"`/`"reset links"` wording, and lacked an in-app **Copy Code** button with clipboard fallback.

---

## 2. Actual Supabase Recovery Template Configuration
- **Local template file (`supabase/templates/recovery.html`)**:
  - Subject (`<title>`): `Your ScamShield Password Reset Code`
  - Uses `{{ .Token }}` (no `{{ .ConfirmationURL }}`, no `<a href=...>` magic-link CTA).
  - Includes ScamShield header/branding, clear recovery explanation, large selectable monospace code block (`user-select: all`), 60-minute expiry note, never-share-this-code warning, and ignore-if-not-requested guidance.
- **Local Supabase CLI config (`supabase/config.toml`)**:
  - Configured `[auth.email.template.recovery]` (`subject = "Your ScamShield Password Reset Code"`, `content_path = "./supabase/templates/recovery.html"`) and `[auth.email.template.magic_link]`.
- **Hosted Supabase Dashboard (`twrdubnndhgbqlaeeabl`)**:
  - **Not modified** per task restrictions. **Reset password** in **Authentication → Emails** must be updated to use `supabase/templates/recovery.html` with subject `Your ScamShield Password Reset Code` (and **Magic link or OTP** should use `supabase/templates/magic_link_otp.html` with subject `Your ScamShield Sign-in Code`).

---

## 3. Files Changed
- `dashboard/src/components/AuthModal.tsx`: Updated button label to `Send Password Reset Code`, removed leftover `"reset link"` / `"reset links"` text, added `handleOtpPaste` (6–8 digit sanitization), and added the `Copy Code` / `Copied!` button with `disabled={loading || !otpCode.trim()}` and clipboard-permission fallback.
- `dashboard/src/lib/supabase.ts`: Updated fallback validation regex/message to 6–8 digits (`/^\d{6,8}$/`).
- `supabase/templates/recovery.html`: Updated `<title>` to `Your ScamShield Password Reset Code` and polished branding/code card.
- `supabase/config.toml`: Added `[auth.email.template.magic_link]` and `[auth.email.template.recovery]`.
- `tests/phase8_13_true_otp_auth.test.js`: Updated label assertion to `"Send Password Reset Code"`.
- `tests/phase8_14_password_recovery_otp_fix.test.js`: Added Phase 8.14 template, UI, mocked auth flow, and copy/paste tests.

---

## 4. OTP Verification Implementation
- `handleForgotSubmit` calls `client.auth.resetPasswordForEmail(cleanEmail)` (no `redirectTo` magic-link flow) and transitions to `recovery_otp`.
- `handleVerifyRecoveryCode` validates `/^\d{6,8}$/` and calls `client.auth.verifyOtp({ email: cleanEmail, token, type: "recovery" })`.
- Only after Supabase returns a valid recovery session does `AuthModal` transition to `mode === "reset"`.
- `handleResetPasswordSubmit` validates password length (`>= 8`) and confirmation match, calls `client.auth.updateUser({ password: newPassword })`, and shows success only after Supabase confirms the update.

---

## 5. Copy Code UI Implementation
- Added a **Copy Code** button (copy SVG icon + `"Copy Code"` / `"Copied!"`) directly below the OTP input in both `otp_verify` and `recovery_otp` modes.
- Disabled whenever `otpCode.trim()` is empty (`disabled={loading || !otpCode.trim()}`), so no fake active button is shown when no code is present.
- `handleCopyOtpCode` uses `navigator.clipboard.writeText(value)` and catches permission/availability failures, displaying a safe fallback message instructing the user to select and copy manually.
- `handleOtpPaste` strips non-digits (e.g. spaces/hyphens) and slices to 8 digits for seamless 6–8 digit paste.

---

## 6. Test Results
- **Automated Mocked & Static Verification** (`node --test tests/phase8_14_password_recovery_otp_fix.test.js tests/phase8_13_true_otp_auth.test.js tests/phase8_12_passwordless_auth.test.js tests/phase8_12_email_frontend_and_template.test.js tests/phase8_11_email_gemini_resilience.test.js tests/phase8_10_email_dispatch_and_metrics.test.js tests/phase8_9_email_dashboard_fix.test.js tests/phase8_8_fixes.test.js`): **27/27 passed**.
- **Dashboard Build** (`npm --prefix dashboard run build`): **passed** (`tsc && vite build`).
- **Live Recovery Email Delivery**: Not executed in this turn (separate from mocked tests; requires updating the hosted Supabase **Reset password** template first).

---

## 7. Remaining Dashboard Configuration & Deployment Requirements
1. In **Supabase Dashboard → Authentication → Emails → Reset password**:
   - Set **Subject** to `Your ScamShield Password Reset Code`.
   - Paste `supabase/templates/recovery.html` into **Body** and save.
2. In **Supabase Dashboard → Authentication → Emails → Magic link or OTP**:
   - Ensure **Subject** is `Your ScamShield Sign-in Code` and **Body** is `supabase/templates/magic_link_otp.html`.
3. Rebuild/redeploy the dashboard (`dashboard/`) when ready to publish the updated `AuthModal.tsx` UI.
