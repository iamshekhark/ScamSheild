# Phase 8.8 — OAuth Security Report

## Verified Secret & Scope Audit
- **Edge Function Secrets Read**:
  - `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`
  - `MICROSOFT_CLIENT_ID` (fallback `AZURE_CLIENT_ID`), `MICROSOFT_CLIENT_SECRET`, `MICROSOFT_TENANT_ID` (default `common`)
  - `TOKEN_ENCRYPTION_KEY` (AES-256-GCM at-rest token encryption)
- **Scopes**:
  - Google: `gmail.readonly`, `userinfo.email`, `openid`
  - Microsoft: `Mail.Read`, `User.Read`, `offline_access`
- **Frontend `.env` Audit**: Only public `VITE_GOOGLE_CLIENT_ID`, `VITE_MICROSOFT_CLIENT_ID`, `VITE_MICROSOFT_TENANT_ID` are present; zero OAuth client secrets or service-role keys are exposed in frontend or extension code.
- **In-App Guide**: Replaced broken `docs/OAUTH_SETUP_GUIDE.md` alert in `EmailConnections.tsx` with an in-app setup guide distinguishing public config vs server-side Supabase secrets and explaining `window.location.origin/` PKCE callback behavior.
