# ScamShield — Sign-in OTP Implementation Report

**Component:** `dashboard/src/components/AuthModal.tsx`

## Flow Implemented
1. **Email Entry & Send (`handleSendSignInCode`):**
   - Calls `client.auth.signInWithOtp({ email: cleanEmail, options: { shouldCreateUser: false } })`.
   - Non-enumerating: suppresses `"Signups not allowed"` / `"not found"` errors and displays masked email confirmation (`maskAuthEmail`).
   - Enforces 60-second `otpCooldown` and handles `429` rate limits.
2. **OTP Input & Verification (`mode === "otp_verify"`, `handleVerifySignInCode`):**
   - Single centered numeric input (`id="auth-otp-input"`, `maxLength={8}`, `autoFocus`, `autoComplete="one-time-code"`, `onPaste` digit sanitization).
   - Calls `client.auth.verifyOtp({ email: cleanEmail, token, type: "email" })`.
   - Establishes session (`onAuthenticated(res.data.user, !isLiveSupabaseConfigured)`) and closes modal into the authenticated dashboard.
3. **Copy Code Button:**
   - Present below the OTP input; disabled (`disabled={loading || !otpCode.trim()}`) whenever no code is entered in the UI; shows `"Copied!"` on success and a safe fallback error if clipboard access is blocked.
4. **Controls:** Resend Code with 60s cooldown, Change email, expiry note, loading states, and invalid/expired error feedback.
