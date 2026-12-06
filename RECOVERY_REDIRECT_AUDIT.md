# ScamShield — Recovery Redirect Audit

1. **Frontend (`AuthModal.tsx`):** `resetPasswordForEmail(cleanEmail)` does **not** pass a `redirectTo` parameter.
2. **Why `redirect_to=http://localhost:5173/` Appears in Emails:**
   - Because hosted **Reset password** still uses `{{ .ConfirmationURL }}`, Supabase appends `redirect_to` from **Authentication → URL Configuration → Site URL**, which is currently `http://localhost:5173/`.
   - Switching the hosted **Reset password** template to `{{ .Token }}` eliminates the recovery hyperlink entirely.
3. **Production Frontend URL Check:**
   - No deployed production frontend domain is configured in `render.yaml`, `dashboard/`, or `supabase/functions/` (`ALLOWED_ORIGINS` is also unset on hosted Edge Functions).
   - **Proposed Change (Awaiting Approval + Confirmed Domain):** Update Supabase **Site URL** from `http://localhost:5173/` to your confirmed deployed ScamShield frontend URL, keeping `http://localhost:5173/*` only in **Redirect URLs** for local development.
