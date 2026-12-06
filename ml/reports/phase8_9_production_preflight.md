# Phase 8.9 — Production Deployment Preflight Plan

**Status:** PREFLIGHT COMPLETE — **STOPPED BEFORE EXECUTION** (Awaiting explicit final approval).

---

## 1. Verified Deployment Target
- **Supabase Project Ref:** `twrdubnndhgbqlaeeabl` (confirmed in `supabase/.temp/project-ref` and `dashboard/.env.local`)
- **Supabase URL:** `https://twrdubnndhgbqlaeeabl.supabase.co`
- **Local CLI Check:**
  - `supabase` binary was not found on `PATH` (`where.exe supabase` returned not found), and `npx supabase` returned `403 Forbidden` from `registry.npmjs.org`.
  - However, a cached Supabase CLI binary was located at:
    `C:\Users\shekh\AppData\Local\npm-cache\_npx\aa8e5c70f9d8d161\node_modules\@supabase\cli-windows-x64\bin\supabase.exe`
  - **Prerequisite:** Use that binary path (or add it to `PATH`) and confirm authentication (`supabase projects list`) before executing the deployment commands below.

---

## 2. Database Migration Review
- **File:** `supabase/migrations/20261202000000_phase8_extension_sync.sql`
- **Table Conflict Check:** Creates `extension_devices`, `extension_pairing_codes`, `website_visit_events`, and `user_privacy_settings` (`CREATE TABLE IF NOT EXISTS`). Zero conflicts with existing migrations (`init_scamshield_schema`, `email_integration_alerts`, `payment_scam_verification`, `secure_oauth_flow`, `phase2_security_hardening`, `phase3_mailbox_sync_cursor`, `email_batch_scanning`, `phase5_4_shadow_observation`, `phase7_1_shadow_ai_reviews`).
- **RLS & Ownership:** `ENABLE ROW LEVEL SECURITY` on all 4 tables with `auth.uid() = user_id` policies.
- **Device-Token Security:** Stores only `token_hash` (SHA-256) and `token_prefix`; `REVOKE SELECT (token_hash) ON public.extension_devices FROM authenticated, anon` prevents client-side reads of token hashes.
- **Pairing-Code Security:** Stores SHA-256 `code_hash`, enforces 10-minute `expires_at`, and atomically marks `used_at` (`WHERE used_at IS NULL`) for single-use enforcement.
- **Event Idempotency & Indexes:** `uq_website_visit_events_user_event` on `(user_id, event_id)`, plus indexes on `(user_id, visited_at DESC)`, `(user_id, domain)`, `(user_id, status)`, and `(user_id, created_at DESC)`.
- **Retention Note:** `user_privacy_settings.retention_days` enforces `IN (7, 30, 90, 365)`. User-initiated full and per-domain deletion are live via `extension-sync`; automated scheduled TTL pruning (e.g., `pg_cron`) is not yet part of this migration and can be added separately if desired.

---

## 3. Edge Function & CORS Review
- **Files to Deploy:**
  - `supabase/functions/extension-sync/index.ts`
  - `supabase/functions/inspect-website/index.ts`
  - `supabase/functions/_shared/cors.ts` (shared dependency bundled with deployed functions)
- **Authentication & Gateway `verify_jwt` Critical Note:**
  - `extension-sync` handles three auth modes:
    1. User JWT (`Authorization: Bearer <jwt>`) for `create_pairing_code`, `revoke_device`, `delete_history`, `update_privacy_settings`, `get_sync_overview`.
    2. Scoped Device Token (`X-Extension-Device-Token: ss_dev_*`, SHA-256 verified against active `extension_devices`) for `ingest_events`.
    3. Single-use pairing code exchange (`exchange_pairing_code`) without a user JWT.
  - **Must deploy `extension-sync` with `--no-verify-jwt`** (otherwise Supabase's gateway rejects `exchange_pairing_code` and `ingest_events` before reaching the function).
- **CORS (`_shared/cors.ts`):** Allows `ALLOWED_ORIGINS`, `chrome-extension://`, and `localhost` / `127.0.0.1` dev/preview origins; includes `x-extension-device-token` in `Access-Control-Allow-Headers`.
- **Payload, Rate & SSRF Limits:**
  - `extension-sync`: max 5 pairing codes per 10 min per user (`429`); max 50 events per batch; strict field length/score/enum sanitization; server-side enforcement of `full_url_sync_enabled`.
  - `inspect-website`: `MAX_REDIRECTS = 5`, `FETCH_TIMEOUT_MS = 8000`, `MAX_BODY_BYTES = 524288`, private/loopback/metadata IP blocking, DNS rebinding protection, binary download blocking, and non-executing SPA metadata extraction.
- **Logging & Redaction:** No raw tokens, pairing codes, OAuth secrets, or passwords are logged.

---

## 4. Exact Deployment Commands (DO NOT RUN WITHOUT FINAL APPROVAL)

```powershell
# 0. Verify link to the intended production project
supabase link --project-ref twrdubnndhgbqlaeeabl

# 1. Apply Phase 8 database migration
supabase db push

# 2. Deploy extension-sync (MUST use --no-verify-jwt for device-token & pairing exchange)
supabase functions deploy extension-sync --project-ref twrdubnndhgbqlaeeabl --no-verify-jwt

# 3. Deploy updated inspect-website (includes updated _shared/cors.ts & SPA shell handling)
supabase functions deploy inspect-website --project-ref twrdubnndhgbqlaeeabl
```

---

## 5. Required Secrets
- `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`: Automatically injected by Supabase Edge Runtime.
- No new secrets are required for `extension-sync` or `inspect-website` (`ALLOWED_ORIGINS` may optionally be set in Supabase secrets if deploying the dashboard to a custom production domain).

---

## 6. Backup Status & Rollback Instructions
- **Backup Status:** No remote backup or snapshot was taken in this preflight step. Before running `supabase db push`, verify/create a Supabase database backup in the Supabase Dashboard (Project `twrdubnndhgbqlaeeabl` → Database → Backups).
- **Database Rollback (if needed after migration):**
  ```sql
  DROP TABLE IF EXISTS public.website_visit_events;
  DROP TABLE IF EXISTS public.extension_pairing_codes;
  DROP TABLE IF EXISTS public.extension_devices;
  DROP TABLE IF EXISTS public.user_privacy_settings;
  ```
- **Edge Function Rollback:** Redeploy the previous Git commit of `inspect-website` and `_shared/cors.ts`, or delete `extension-sync` (`supabase functions delete extension-sync --project-ref twrdubnndhgbqlaeeabl`).

---

## 7. Production Smoke-Test Plan (Post-Deployment)
1. **Extension Pairing:** Sign in to dashboard → Extension Connect → Generate Pairing Code → Exchange in extension popup → verify `Paired` status and `extension_devices` row.
2. **Website Activity Upload & Dashboard Display:** Enable opt-in Website History Sync → visit a public HTTPS page → flush queue → verify domain, risk score, scan status, and accurate timestamp appear in Website Activity.
3. **Duplicate Events:** Resend the same `event_id` → verify idempotent upsert creates only 1 row.
4. **Disabled Synchronization:** Toggle sync OFF in Privacy Controls → verify `ingest_events` returns `sync_paused: true` (`inserted: 0`) without revoking the device token.
5. **Device Revocation:** Revoke device on dashboard → attempt `ingest_events` with revoked token → verify HTTP `401` (`EXTENSION_REVOKED`) and extension clears `device_token`.
6. **Unauthorized Requests & CORS:** Call `create_pairing_code` without JWT → verify `401` (`AUTH_REQUIRED`); verify `OPTIONS` preflight passes from dashboard origin and `chrome-extension://`.
7. **Website Inspection:** Inspect `https://www.instagram.com/accounts/emailsignup/` → verify `INCOMPLETE` SPA notice, deterministic rules message, hidden unexecuted ML fields, and no false brand impersonation.

---

## 8. Expected Impact & Outstanding Blockers
- **Expected Impact:** Unblocks `extension-sync` (`404` → `200/204`), enables opt-in multi-device extension-to-dashboard activity sync, enforces verified-only/confidence UI rules, and improves SPA inspection transparency.
- **Outstanding Blockers:**
  1. Install & authenticate `supabase` CLI (or run from an environment with Supabase CLI access).
  2. Confirm Supabase DB backup before `supabase db push`.
  3. Explicit final approval to execute the deployment commands above.
