# ScamShield — Notification Delivery Phase 2: Provider Integration Audit

**Date:** 2026-12-08  
**Mode:** Strictly Read-Only Architecture & Provider Audit  
**Inputs:** `SCAMSHIELD_NOTIFICATION_DELIVERY_ROOT_CAUSE_AUDIT.md`, `SCAMSHIELD_NOTIFICATION_DELIVERY_PHASE_1_REPORT.md`  

---

## 1. Audit of Existing `mail-service/`

### Inspected Files
- `mail-service/src/server.js`
- `mail-service/src/mailer.js`
- `mail-service/.env.example`
- `render.yaml`
- `supabase/functions/_shared/emailSender.ts`

### Findings
1. **Original Intent vs. Current Role:**
   - `mail-service/` was originally built as the primary outbound Nodemailer SMTP microservice (paired with Gmail SMTP in `mail-service/.env.example` and Render deployment in `render.yaml`), and `MAIL_SERVICE_API_KEY` was provisioned in Supabase secrets (`2026-10-20`).
   - `mail-service/src/server.js:228-258` exposes `POST /send` (`// Generic Transactional Email Dispatch (compatible with Supabase emailSender)`), protected by `requireApiKey` (`X-API-Key` or `Bearer` with `crypto.timingSafeEqual`) and an in-memory IP rate limiter (`60 req/min`).
   - However, in the current architecture, **all 5 notification workflows** (`high_risk_alert`, `weekly_summary`, `verification_code`, `mailbox_revoked`, `email_alert_critical`) execute inside **cloud-hosted Supabase Edge Functions** via `sendTransactionalEmail()` (`_shared/emailSender.ts`).
2. **Concrete Gaps in `mail-service` for Cloud Edge Function Invocation:**
   - **Not Deployed / Unreachable:** `MAIL_SERVICE_URL` is not set in Supabase secrets. Cloud Edge Functions cannot reach `http://localhost:8787` on a developer machine.
   - **Cold-Start vs. Edge Timeout Mismatch:** `render.yaml` configures `scamshield-mail-service` on Render `plan: free` (sleeps after 15 minutes; 30–50s cold start). `_shared/emailSender.ts` enforces `PROVIDER_TIMEOUT_MS = 8000` (8s), and `mailer.js` uses 10s–15s SMTP timeouts, causing `AbortError` (`MAIL_REQUEST_TIMEOUT`) on cold starts or slow SMTP handshakes.
   - **Flat `500` Error Mapping:** `mail-service/src/server.js:251-257` catches all `mailer.sendMail()` errors and returns **HTTP `500`**. Consequently, `emailSender.ts` cannot distinguish 4xx rejections from 5xx outages and unnecessarily retries permanent errors 3 times.
   - **Redundant Legacy Endpoints:** `server.js` still carries legacy `/send-verification-code`, `/verification/request`, `/send-password-reset`, `/send-alert`, and `/oauth/*` routes that duplicate Supabase Edge Functions.

---

## 2. Provider Architecture Comparison

| Dimension | Option A: Existing Node `mail-service` (HTTP → Nodemailer → Gmail SMTP) | Option B: Direct Resend REST API (Edge Function → `api.resend.com`) | Option C: Direct SMTP inside Edge Functions (Deno) |
|---|---|---|---|
| **Implementation Readiness** | Implemented (`mail-service/` + `emailSender.ts` branch), but unhosted (`MAIL_SERVICE_URL` unset) and `POST /send` collapses all errors to HTTP `500`. | **Fully implemented** in `_shared/emailSender.ts:128-174` with `400/401/403/422/429/5xx` classification; only `RESEND_API_KEY` + `FROM_EMAIL` secrets are missing. | **Not implemented.** No Deno SMTP adapter exists in `supabase/functions/_shared/`. |
| **Authentication** | Two-hop: `MAIL_SERVICE_API_KEY` (`X-API-Key`) to Node service + Gmail `SMTP_USER`/`SMTP_PASS` (Google App Password). | Single-hop: `Authorization: Bearer ${RESEND_API_KEY}` over HTTPS. | SMTP `USER`/`PASS` stored directly in Edge Function secrets. |
| **Sender-Domain Verification** | Uses Gmail account (`support.scamsheild@gmail.com`); no custom domain DNS required, but Gmail rate-limits automated sending and flags bulk alerts. | Requires verified custom domain (SPF/DKIM) for arbitrary recipients; Resend's `onboarding@resend.dev` sandbox can only deliver to the Resend account owner's email. | Depends on SMTP relay; Gmail/Outlook block or throttle cloud-IP SMTP connections. |
| **Delivery Tracking** | Returns Nodemailer `info.messageId` (`accepted`/`rejected` arrays). | Returns Resend `data.id` (`provider_message_id`) immediately on HTTP `200`. | SMTP `250 OK` queue ID only (if supported). |
| **Retry Behaviour** | `emailSender.ts` retries 3× (300ms/600ms backoff), but `server.js` `500` responses trigger retries even on permanent recipient/config errors. | Clean: `emailSender.ts` retries 3× only on `5xx`/timeout/network errors and stops immediately on `400/401/403/422/429`. | Would require custom Deno TCP/TLS retry & timeout handling. |
| **Error Handling** | Lossy (`500` for all `sendMail` failures); `mailer.js` sanitizes `SMTP_PASS`. | Structured HTTP status & JSON error messages mapped cleanly to `EmailDispatchErrorCode`. | Raw SMTP response codes; harder to debug in Edge runtime. |
| **Security** | Larger attack surface: public Express server, CORS surface, `SMTP_PASS` + `MAIL_SERVICE_API_KEY` management. | Minimal attack surface: outbound HTTPS-only from Edge Function to `api.resend.com`, zero inbound server ports. | Exposes long-lived SMTP password if compromised. |
| **Operational Complexity** | **High:** Must run/deploy a separate Node service (`Render`/tunnel), keep it awake, and maintain Gmail App Passwords. | **Low:** Serverless HTTPS call; zero extra infrastructure to host or keep alive. | **Medium-High:** Edge Functions are short-lived and poorly suited for raw TCP/SMTP sockets. |
| **College Demo Suitability** | Fragile if running locally (Supabase Cloud cannot reach `localhost:8787`) or on Render free tier (cold-start timeouts). | **Best:** Works reliably from Cloud Edge Functions with local Dashboard (`localhost:5173`) and zero extra servers. | Poor: unreliable from cloud Edge Functions. |

---

## 3. Notification Architecture & Ownership Trace

```text
Dashboard (localhost:5173)
  │  supabase.functions.invoke("process-email-notification" | ...)
  ▼
Supabase Edge Function (process-email-notification / scan-email / request-email-verification / etc.)
  │  Checks user auth, preferences, recipient_verified
  ▼
Shared Dispatcher (_shared/emailSender.ts :: sendTransactionalEmail)
  │  1. Deduplication check (notification_delivery_log)
  │  2. Recipient & provider config validation
  │  3. Outbound HTTPS dispatch (Resend API) + bounded 3x retry
  ▼
Email Provider (Resend REST API: https://api.resend.com/emails)
  │  Returns HTTP 200 { id } OR 4xx/5xx error JSON
  ▼
_shared/emailSender.ts
  │  Upserts notification_delivery_log:
  │    - delivery_status ('delivered' | 'failed')
  │    - attempt_count (actual provider HTTP invocations)
  │    - provider_message_id (Resend `id`)
  │    - last_error_code (structured EmailDispatchErrorCode)
  │    - sent_at (UTC ISO timestamp on delivery)
  ▼
Recipient Inbox  <──  (Provider delivers email asynchronously after HTTP 200 acceptance)
```

### Architectural Ownership Decisions
- **Who owns delivery:** Supabase Edge Functions via `_shared/emailSender.ts` should remain the single transactional delivery orchestrator.
- **Should Edge Functions call Node `mail-service`?** **No** as the primary path. Calling `mail-service` adds an unnecessary network hop, cold-start latency, and a separate server to host/secure just to wrap Nodemailer.
- **Is direct Resend integration redundant?** **No.** Direct Resend integration in `emailSender.ts` is the cleanest, lowest-latency serverless path and makes hosting `mail-service` unnecessary for transactional email. (`mail-service` should be retained only as an optional local/self-hosted SMTP fallback.)
- **How status and message IDs return to Supabase:** Synchronously in `sendTransactionalEmail()` — Resend's HTTP response provides `data.id` (stored in `provider_message_id`), HTTP status maps to `last_error_code`, and `attempt_count` + `delivery_status` are upserted directly into `public.notification_delivery_log` using `SUPABASE_SERVICE_ROLE_KEY`.

---

## 4. Recommended Primary Architecture

### Selection: **Direct Resend REST API via Supabase Edge Functions (`_shared/emailSender.ts`)**

**Why:**
1. Already implemented and tested in `supabase/functions/_shared/emailSender.ts` with proper 4xx/5xx classification and `notification_delivery_log` persistence.
2. Zero extra hosting or tunneling required when running the Dashboard locally against cloud Supabase (`twrdubnndhgbqlaeeabl`).
3. Sub-second API response well within `PROVIDER_TIMEOUT_MS = 8000`, avoiding Render cold-start timeouts.
4. Returns deterministic provider message IDs (`data.id`) and structured HTTP errors.

### Required Configuration (No Secret Values Exposed)
- **Location:** Supabase Cloud Edge Function Secrets (`twrdubnndhgbqlaeeabl`) — **not** frontend `.env` files.
- **Required Environment Variable Names:**
  - `RESEND_API_KEY` (Resend API key)
  - `FROM_EMAIL` (Verified sender identity, e.g., `ScamShield Security <alerts@your-verified-domain.com>`, or `ScamShield Security <onboarding@resend.dev>` for owner-only demo testing)
- **Unset / Keep Unset for Option B:**
  - Leave `MAIL_SERVICE_URL` unset in Supabase secrets so `emailSender.ts` deterministically selects the Resend branch (`hasResend`) rather than attempting to call `mail-service`.

### Sender-Domain Verification Requirement
- **For arbitrary user recipients:** Add and verify a custom sending domain in Resend (DNS `SPF` + `DKIM` records) and set `FROM_EMAIL` to an address on that domain.
- **For a local college demonstration without a custom domain:** Resend's built-in test sender `onboarding@resend.dev` requires **no DNS setup**, but Resend restricts delivery exclusively to the Resend account's registered owner email (e.g., `shekharkambale352@gmail.com`). Attempting to send to other recipients with `onboarding@resend.dev` will return `403`/`422` (`MAIL_SENDER_NOT_VERIFIED` / `MAIL_PROVIDER_REJECTED`).

### Local Testing & Verification Approach
1. **Mocked Unit Verification (Zero Emails):** Continue running `node --test tests/notification_delivery_observability.test.js` to validate attempt counting, error codes, retries, and deduplication.
2. **Controlled Live Smoke Test (Post-Approval):** Once `RESEND_API_KEY` and `FROM_EMAIL` are set and Phase 1 Edge Functions (`process-email-notification`, `request-email-verification`, `send-weekly-security-summary`, `scan-email`, `disconnect-email-account`) are deployed, trigger **one** `Send Test Alert` from `NotificationSettings` to the verified owner email and confirm `delivery_status = "delivered"`, `attempt_count = 1`, and a populated `provider_message_id`.

### Safe Rollback Strategy
- Removing `RESEND_API_KEY` from Supabase secrets immediately reverts `emailSender.ts` to fail-closed `MAIL_CONFIGURATION_MISSING` (`attempt_count = 0`, zero provider calls).
- Alternatively, setting `MAIL_SERVICE_URL` (pointing to a live HTTPS `mail-service` deployment) + `MAIL_SERVICE_API_KEY` switches `emailSender.ts` back to Option A without any code changes because `hasMailService` is evaluated before `hasResend`.

---

## 5. Implementation Plan (Awaiting Approval — Do Not Execute Yet)

1. **Provision Resend Credentials & Sender Identity:**
   - Create/verify sender in Resend (custom domain DNS or `onboarding@resend.dev` for owner-only college demo).
   - Set `RESEND_API_KEY` and `FROM_EMAIL` in Supabase Edge Function secrets for `twrdubnndhgbqlaeeabl`.
2. **Deploy Phase 1 Observability Edge Functions:**
   - Deploy `process-email-notification`, `request-email-verification`, `resend-email-verification`, `send-weekly-security-summary`, `scan-email`, and `disconnect-email-account` so all callers use the updated `_shared/emailSender.ts`.
3. **Optional `mail-service` Hardening (Only if Fallback Needed):**
   - Update `mail-service/src/server.js` `POST /send` to map validation/rejection errors to `400`/`422` instead of `500`.
4. **Post-Deploy Verification:**
   - Execute one controlled `Send Test Alert` and verify `notification_delivery_log` + inbox receipt.
