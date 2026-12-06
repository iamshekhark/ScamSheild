# ScamShield — Password Recovery OTP Report

**Component:** `dashboard/src/components/AuthModal.tsx`

## Flow Implemented
1. **Send Password Reset Code (`mode === "forgot"`, `handleForgotSubmit`):**
   - Calls `client.auth.resetPasswordForEmail(cleanEmail)` (no magic-link `redirectTo`) and transitions to `mode === "recovery_otp"`.
2. **Verify Recovery OTP (`mode === "recovery_otp"`, `handleVerifyRecoveryCode`):**
   - Validates 6–8 digit code (`/^\d{6,8}$/`) and calls `client.auth.verifyOtp({ email: cleanEmail, token, type: "recovery" })`.
   - Includes Resend Code (60s cooldown), Change email, Copy Code (disabled when input is empty), expiry note, and invalid/expired error handling.
3. **New Password Form (`mode === "reset"`, `handleResetPasswordSubmit`):**
   - Rendered **only after** `verifyOtp({ type: "recovery" })` returns a valid recovery session.
   - Validates `>= 8` chars and password match, calls `client.auth.updateUser({ password: newPassword })`, and displays success + `Return to Sign In` only after Supabase confirms the update.
