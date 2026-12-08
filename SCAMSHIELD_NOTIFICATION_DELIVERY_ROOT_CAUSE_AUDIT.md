# ScamShield — Notification Delivery Failure Root Cause Audit

**Date:** 2026-12-08  
**Scope:** Strictly read-only root-cause investigation of 34/34 `FAILED` notifications (`Attempts: 0`) across `high_risk_alert`, `weekly_summary`, `verification_code`, `mailbox_revoked`, and `email_alert_critical`, including sample event `high_risk_test_alert_1796745744807` for `shekharkambale352@gmail.com`.  
**Hosted Supabase Project:** `twrdubnndhgbqlaeeabl`  

---

## 1. Executive Summary — Exact Failure Points

1. **Primary Cause of Delivery Failure (`0 delivered / 34 failed`):**
   - Live Supabase Edge Function secrets on project `twrdubnndhgbqlaeeabl` are missing **both** outbound mail provider configurations required by `sendTransactionalEmail()` in `supabase/functions/_shared/emailSender.ts`:
     - **Option A (`mail-service`):** `MAIL_SERVICE_API_KEY` is present, but **`MAIL_SERVICE_URL` is NOT SET**.
     - **Option B (`Resend API`):** **`RESEND_API_KEY` is NOT SET**, and **`FROM_EMAIL` is NOT SET** (falling back to `"ScamShield Security <alerts@scamshield.local>"`, an unverified `.local` domain).
   - Because neither provider is configured, `sendTransactionalEmail()` hits the `else` branch (`emailSender.ts:175-181`), sets `lastErrorCode = "MAIL_CONFIGURATION_MISSING"`, aborts before making any network or SMTP call, and writes `delivery_status = "failed"` to `public.notification_delivery_log`.

2. **Exact Cause of `Attempts: 0` on Every Record:**
   - In `supabase/functions/_shared/emailSender.ts:198-206`, the `upsert` into `public.notification_delivery_log` **never sets or increments `attempt_count`**.
   - The table column is defined as `attempt_count INTEGER NOT NULL DEFAULT 0` (`supabase/migrations/20261018010000_email_integration_alerts.sql:103`).
   - Because `attempt_count` is omitted from the upsert payload, PostgreSQL always stores `0` — even if the retry loop (`attempt = 1..3`) executed multiple provider attempts.

3. **Observability & UI Misattribution Gap:**
   - `emailSender.ts:204` writes `lastError.slice(0, 100)` (truncated prose) into `last_error_code` instead of the structured `EmailDispatchErrorCode` (`MAIL_CONFIGURATION_MISSING`).
   - `process-email-notification/index.ts:99-106` returns HTTP `200` with `{ success: false, deliveryStatus: "failed", messageId: "" }`, omitting `error` and `errorCode`.
   - `dashboard/src/components/NotificationSettings.tsx:338-388` **never displays `log.last_error_code`** in either the table row or the expanded details panel, and instead displays a static banner blaming *"Resend API domain verification or mail transport credentials"*.

---

## 2. Phase 1 — Delivery Lifecycle & Sample Event Trace

### Delivery Lifecycle Diagram

```mermaid
flowchart TD
    A["Trigger Event<br/>(Dashboard button, scan-email, disconnect, verification, weekly cron)"] --> B["Edge Function Worker<br/>(e.g. process-email-notification)"]
    B --> C{"Preferences &<br/>recipient_verified?"}
    C -- No --> D["Return 200 skipped: true<br/>(No log row written)"]
    C -- Yes --> E["Build template & deduplicationKey<br/>e.g. high_risk_test_alert_1796745744807"]
    E --> F["sendTransactionalEmail() in _shared/emailSender.ts"]
    F --> G{"Existing log row with<br/>delivery_status = 'delivered'?"}
    G -- Yes --> H["Return deliveryStatus: 'suppressed'"]
    G -- No --> I{"Provider Configured?<br/>(MAIL_SERVICE_URL+KEY or RESEND_API_KEY)"}
    I -- "Neither set (CURRENT STATE)" --> J["Break immediately on attempt=1<br/>errorCode = MAIL_CONFIGURATION_MISSING<br/>No HTTP/SMTP call made"]
    I -- "Option A: MAIL_SERVICE_URL + KEY" --> K["POST MAIL_SERVICE_URL/send<br/>(up to 3 attempts, 300ms/600ms backoff)"]
    I -- "Option B: RESEND_API_KEY" --> L["POST https://api.resend.com/emails<br/>(up to 3 attempts, 300ms/600ms backoff)"]
    J --> M["Upsert notification_delivery_log<br/>delivery_status = 'failed'<br/>attempt_count OMITTED -> DB DEFAULT 0<br/>last_error_code = lastError.slice(0, 100)"]
    K --> M
    L --> M
    M --> N["NotificationSettings.tsx reads log<br/>Shows FAILED, Attempts: 0, hides last_error_code"]
```

### Trace of Sample Event (`high_risk_test_alert_1796745744807`)

1. **Event Creation (`dashboard/src/components/NotificationSettings.tsx:87-118`):**
   - Clicking **🚀 Send Test Alert** invokes `supabase.functions.invoke("process-email-notification", ...)` with:
     - `notificationType: "high_risk_alert"`
     - `payload.fingerprint: "test_alert_" + Date.now()` (e.g. `"test_alert_1796745744807"`)
2. **Worker Execution (`supabase/functions/process-email-notification/index.ts:46-97`):**
   - Verifies caller auth and loads `notification_preferences` for `userId` (`recipient_email: shekharkambale352@gmail.com`, `recipient_verified: true`).
   - Constructs `dedupKey = \`high_risk_${payload.fingerprint || Date.now()}\`` → **`high_risk_test_alert_1796745744807`**.
   - Calls `sendTransactionalEmail(...)` synchronously (there is **no** queue table or background cron/queue worker).
3. **Deduplication Check (`supabase/functions/_shared/emailSender.ts:54-68`):**
   - Queries `notification_delivery_log` for `(user_id, deduplication_key)`.
   - Only suppresses if `existingLog.delivery_status === "delivered"`. Because the key includes a millisecond timestamp (`1796745744807`), no prior row exists; deduplication did **not** suppress dispatch.
4. **Provider Dispatch (`supabase/functions/_shared/emailSender.ts:76-181`):**
   - `MAIL_SERVICE_URL` is empty `""` → skips Option A (`mail-service`).
   - `RESEND_API_KEY` is empty `""` → skips Option B (`Resend`).
   - Enters `else` branch (`lines 175-181`), sets `lastErrorCode = "MAIL_CONFIGURATION_MISSING"`, sets `success = false`, and `break`s immediately.
5. **Database Record (`supabase/functions/_shared/emailSender.ts:197-206`):**
   - Upserts `notification_delivery_log` with `delivery_status: "failed"`, `last_error_code: "Neither MAIL_SERVICE_URL nor RESEND_API_KEY is configured on the server. Transactional email dispa"`, `sent_at: null`, and **no `attempt_count` field** (persisting `0`).

### All 5 Notification Types Observed in Logs

| `notification_type` | Producer Edge Function | Deduplication Key Pattern |
|---|---|---|
| `high_risk_alert` | `process-email-notification/index.ts:65-70` | `high_risk_${payload.fingerprint \|\| Date.now()}` |
| `weekly_summary` | `send-weekly-security-summary/index.ts:56-63` | `weekly_${rec.user_id}_${yearWeek}` |
| `verification_code` | `request-email-verification/index.ts:164-171` | `verify_${cleanEmail}_${now.getTime()}` |
| `mailbox_revoked` | `disconnect-email-account/index.ts:121-128` | `revoked_${accountId}_${Date.now()}` |
| `email_alert_critical` | `scan-email/index.ts:164-172` | `scan_alert_${fingerprint}_${dbRiskLevel}` |

---

## 3. Phase 2 — Why `Attempts = 0`

| Question | Finding |
|---|---|
| **What increments `attempt_count`?** | **Nothing.** No production code path in any Edge Function passes or increments `attempt_count` on `notification_delivery_log`. |
| **At which point is an attempt recorded?** | Individual attempts are never recorded. The loop variable `attempt` (`1..3`) is local to `sendTransactionalEmail()` and discarded before the single post-loop `upsert`. |
| **Can an event become `FAILED` without invoking the provider?** | **Yes.** When `MAIL_CONFIGURATION_MISSING` occurs (`emailSender.ts:175-181`), `success = false` and `break` runs before any `fetch()` call, yet `delivery_status = "failed"` is still written. |
| **Does the worker actually execute?** | **Yes.** All 5 Edge Functions execute synchronously and write directly to `notification_delivery_log`. |
| **Are events stuck in a queue?** | **No.** There is no queue table or async worker queue. |
| **Are exceptions swallowed?** | Exceptions during `fetchWithProviderTimeout()` are caught inside the retry loop (`emailSender.ts:182-193`), logged via `console.warn`, and converted into `{ success: false, deliveryStatus: "failed", error, errorCode }`. However, `scan-email` and `disconnect-email-account` ignore the return value, and `process-email-notification` drops `error`/`errorCode` from its HTTP 200 response. |
| **Is there a worker vs. DB status mismatch?** | Both agree on `"failed"`, but `emailSender.ts:204` writes truncated error prose (`lastError.slice(0, 100)`) into `last_error_code` instead of the structured `lastErrorCode` enum, and the UI hides `last_error_code`. |
| **Are retries being skipped?** | Intentionally skipped for `MAIL_CONFIGURATION_MISSING`, `400/401/403/422/429` (`break` statements in `emailSender.ts`). Retries (up to 3 attempts with 300ms/600ms backoff) only run for 5xx/network/timeout exceptions. |
| **Does deduplication suppress dispatch?** | **No.** `emailSender.ts:62` only suppresses when `existingLog.delivery_status === "delivered"`. |

---

## 4. Phase 3 — Provider Configuration & Live Evidence

### Live Supabase Secrets Check (`twrdubnndhgbqlaeeabl`)
Verified via read-only `npx supabase secrets list --project-ref twrdubnndhgbqlaeeabl --output json` (checking presence only; no secret values exposed):

| Secret Name | Status on Production Project | Impact |
|---|---|---|
| `MAIL_SERVICE_API_KEY` | **PRESENT** (updated `2026-10-20`) | Only used if `MAIL_SERVICE_URL` is also set |
| `MAIL_SERVICE_URL` | **NOT SET** | Blocks Option A (`mail-service` SMTP microservice) |
| `RESEND_API_KEY` | **NOT SET** | Blocks Option B (`https://api.resend.com/emails`) |
| `FROM_EMAIL` | **NOT SET** | Defaults to `alerts@scamshield.local` (invalid/unverified sender domain for Resend) |
| `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_ANON_KEY` | **PRESENT** | Allows Edge Functions to write `notification_delivery_log` |

### Deployed Edge Function Versions (`npx supabase functions list --project-ref twrdubnndhgbqlaeeabl`)
- `process-email-notification`: `ACTIVE`, version `18`
- `send-weekly-security-summary`: `ACTIVE`, version `18`
- `request-email-verification`: `ACTIVE`, version `24`
- `scan-email`: `ACTIVE`, version `20`
- `disconnect-email-account`: `ACTIVE`

### Local Environment Notes
- Root `.env` defines `MAIL_SERVICE_URL`, and `mail-service/.env` defines `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_SERVICE_API_KEY`, `FROM_EMAIL` for **local** development only.
- Cloud-hosted Supabase Edge Functions cannot reach `http://localhost:8787`; they require either `RESEND_API_KEY` + verified `FROM_EMAIL` in Supabase secrets, or a publicly reachable HTTPS `MAIL_SERVICE_URL`.

---

## 5. Phase 4 — Error Observability Assessment

| Observability Signal | Currently Recorded? | Gap |
|---|---|---|
| Worker execution errors | Partial (`console.warn` only) | Not returned by `process-email-notification` or shown in UI |
| Provider request attempts | **No** (`attempt_count` always `0`) | `emailSender.ts` omits `attempt_count` in `upsert` |
| Provider HTTP response codes | **No** | Collapsed into prose message before DB write |
| Provider message IDs | Yes (`provider_message_id` on success) | Not rendered in `NotificationSettings.tsx` |
| Retry counts | **No** | Local loop counter never persisted |
| Final delivery error | Partial (`last_error_code` stores truncated prose) | Truncated to 100 chars; UI never displays `last_error_code` |

### Recommended Error Categories
Persist the structured `EmailDispatchErrorCode` enum (already defined in `emailSender.ts:21-29`) directly into `notification_delivery_log.last_error_code`:
- `MAIL_CONFIGURATION_MISSING` — Neither `MAIL_SERVICE_URL`+`MAIL_SERVICE_API_KEY` nor `RESEND_API_KEY` is configured.
- `MAIL_AUTHENTICATION_FAILED` — Provider returned 401/403 auth failure.
- `MAIL_SENDER_NOT_VERIFIED` — Sender domain/address not verified with provider (e.g. `alerts@scamshield.local`).
- `MAIL_PROVIDER_REJECTED` — 400/422/403 recipient or payload rejection.
- `MAIL_RATE_LIMITED` — Provider 429.
- `MAIL_PROVIDER_TIMEOUT` — `AbortError` after `8000ms` timeout.
- `MAIL_PROVIDER_UNAVAILABLE` — Provider 5xx.
- `INTERNAL_ERROR` — Unexpected runtime/network failure.

---

## 6. Recommended Minimal Fix (Not Implemented — Awaiting Review)

1. **Configure Outbound Provider Secrets in Supabase (Operational):**
   - **Recommended (Resend):** Set `RESEND_API_KEY` and a verified `FROM_EMAIL` in Supabase Edge Function secrets (`npx supabase secrets set RESEND_API_KEY=... FROM_EMAIL=...`).
   - **Alternative (`mail-service`):** Deploy `mail-service/` to a public HTTPS host and set `MAIL_SERVICE_URL` in Supabase secrets (matching `MAIL_SERVICE_API_KEY`).
2. **Track Real Attempt Counts (`supabase/functions/_shared/emailSender.ts`):**
   - Track `attemptsMade` inside the `for (let attempt = 1; attempt <= 3; attempt++)` loop:
     - Increment `attemptsMade` only when an actual provider HTTP request is initiated (remain `0` when blocked by `MAIL_CONFIGURATION_MISSING`, or `1..3` when the provider is called).
   - Add `attempt_count: (existingLog?.attempt_count || 0) + attemptsMade` to the `notification_delivery_log` upsert (fetching `attempt_count` in the initial `select` on line 57).
3. **Persist Structured Error Codes (`supabase/functions/_shared/emailSender.ts`):**
   - Store `last_error_code: success ? null : (lastErrorCode || "INTERNAL_ERROR")` instead of `lastError.slice(0, 100)` so error categories are exact and queryable.
4. **Surface Error Details in Worker & UI:**
   - Return `error` and `errorCode` in `process-email-notification/index.ts` when `result.success === false`.
   - Render `log.last_error_code` (and `log.provider_message_id` when present) in `dashboard/src/components/NotificationSettings.tsx` expanded log details and replace the hardcoded generic banner with status-aware guidance (e.g., specifically calling out `MAIL_CONFIGURATION_MISSING` vs. `MAIL_SENDER_NOT_VERIFIED`).

---

## 7. Phase 5 — Safe Verification Plan (Post-Fix)

1. **Unit / Mock Verification (Zero Live Emails):**
   - Add/extend Node tests (following `tests/phase8_10_email_dispatch_and_metrics.test.js`) covering:
     - `MAIL_CONFIGURATION_MISSING` → `delivery_status: "failed"`, `attempt_count: 0`, `last_error_code: "MAIL_CONFIGURATION_MISSING"`.
     - Provider 5xx retry → 3 provider requests → `attempt_count: 3`, `last_error_code: "MAIL_PROVIDER_UNAVAILABLE"`.
     - Provider 200 on attempt 1 → `delivery_status: "delivered"`, `attempt_count: 1`, `provider_message_id` populated, `last_error_code: null`.
     - `NotificationSettings` rendering of `last_error_code` and `attempt_count`.
2. **Controlled Live Verification (Only After Secrets Are Set & Edge Functions Redeployed):**
   - Trigger **one** `Send Test Alert` to `shekharkambale352@gmail.com` from the dashboard.
   - Verify the new row in `notification_delivery_log` shows `delivery_status: "delivered"`, `attempt_count: 1`, a non-empty `provider_message_id`, and `last_error_code: null`.
   - Confirm receipt in the test inbox.
