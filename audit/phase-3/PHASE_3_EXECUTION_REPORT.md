# ScamShield — Phase 3 Execution Report: Unified Backend & Gmail/Outlook Integration

**Date:** November 22, 2026  
**Status:** COMPLETED (Phase 3 Strict Scope)  
**Governing Skill:** GRAVITAS Engineering Reliability Runtime (`/gravitas`)  
**Scope Invariant:** Phase 3 only. No AI scoring modifications, no production database modifications, no live credential rotations.

---

## Executive Summary

Phase 3 establishes a secure, unified, production-grade mailbox synchronization and audit architecture across Google Gmail and Microsoft Graph (Outlook/Office 365). It resolves previous architectural fragmentation, token exposure risks, and disconnected communication paths by enforcing the single unified pipeline:

$$\text{Chrome Extension / React Dashboard} \xrightarrow[\text{JWT}]{\text{Auth}} \text{Supabase Edge Functions} \xrightarrow[\text{X-API-Key}]{\text{Server-to-Server}} \text{Node Mail Worker} \xrightarrow[\text{OAuth 2.0}]{\text{Direct API}} \text{Gmail / Graph API}$$

All 67 automated tests across 4 test suites execute cleanly with **65 passed, 2 skipped (live SMTP network tests requiring manual enablement), and 0 failed**.

---

## 1. Unified Architecture & Data Flow

```mermaid
sequenceDiagram
    autonumber
    actor User as User (Extension / Dashboard)
    participant Edge as Supabase Edge Function (sync-email-account)
    participant DB as Supabase PostgreSQL (RLS / Encrypted Tokens)
    participant Worker as Node Mail Worker (/internal/audit-mailbox)
    participant Provider as Identity Provider (Google / Microsoft)

    User->>Edge: POST /functions/v1/sync-email-account (Bearer JWT, accountId)
    Note over Edge: Authenticates user session<br/>Validates account ownership
    Edge->>DB: SELECT encrypted_refresh_token FROM connected_mailbox_tokens
    DB-->>Edge: encrypted_refresh_token
    Note over Edge: Decrypts token via dedicated<br/>TOKEN_ENCRYPTION_KEY (AES-256-GCM)
    Edge->>Worker: POST /internal/audit-mailbox (X-API-Key, refreshToken, cursor)
    Note over Worker: Stateless Execution:<br/>Zero local disk token caching
    Worker->>Provider: Refresh access token (Direct OAuth endpoint)
    alt Token Revoked / Consent Invalidated
        Provider-->>Worker: HTTP 400 (invalid_grant)
        Worker-->>Edge: HTTP 200 { status: "token_revoked" }
        Edge->>DB: UPDATE connection_status = 'revoked'
        Edge-->>User: HTTP 200 { status: "token_revoked", reauthRequired: true }
    else Valid Token (with Optional Rotation)
        Provider-->>Worker: HTTP 200 { access_token, refresh_token? }
        Worker->>Provider: Fetch fresh messages (History ID / Delta Link)
        Provider-->>Worker: Messages metadata & snippets
        Note over Worker: Evaluates heuristic security rules<br/>(Sender spoofing, urgency, credential harvesting)
        Worker-->>Edge: HTTP 200 { scannedMessages, nextCursor, rotatedRefreshToken }
        opt Token Rotated by Provider
            Note over Edge: Re-encrypts rotated token
            Edge->>DB: UPDATE connected_mailbox_tokens
        end
        Note over Edge: SHA-256 message fingerprinting & deduplication
        Edge->>DB: UPSERT email_scan_results (idempotent)
        Edge->>DB: UPDATE connected_email_accounts (last_sync_cursor, last_successful_sync_at)
        Edge-->>User: HTTP 200 { success: true, totalScanned, syncedAt }
    end
```

### Key Security & Architectural Invariants Enforced:
1. **Stateless Node Mail Worker:** The Node worker (`mail-service`) operates statelessly for internal synchronization jobs. It does not store plaintext or encrypted refresh tokens on disk (`.token_cache.json` is completely bypassed during worker sync operations).
2. **Zero Secret Exposure to Client:** Browser extensions and dashboard clients never receive OAuth refresh tokens, mail worker API keys (`MAIL_SERVICE_API_KEY`), or Supabase service-role keys.
3. **Strict Tenancy and RLS Isolation:** Edge functions authenticate callers using Supabase JWT and query only accounts matching `user_id = auth.uid()`. Cross-user access is rejected at both the Edge layer and PostgreSQL RLS.
4. **Resilient Token Rotation:** Automatically persists newly issued refresh tokens when upstream providers (notably Microsoft Entra ID) cycle refresh tokens during refresh operations.
5. **Decoupled Incremental Synchronization:** Provider-specific state (`historyId` for Gmail, `@odata.deltaLink` for Microsoft Graph) is stored in the generic `last_sync_cursor` column, avoiding redundant full mailbox scans.

---

## 2. File-by-File Modifications & New Files

| File | Type | Changes & Responsibility |
| :--- | :--- | :--- |
| `mail-service/src/server.js` | Modified | • Added `refreshAccessTokenDirect(provider, refreshToken)` handling token rotation & invalid grant detection.<br/>• Enhanced `fetchAndAuditGmailMessages` with incremental Gmail History API querying & fallback.<br/>• Enhanced `fetchAndAuditOutlookMessages` with Microsoft Graph delta query & `@odata.deltaLink` extraction.<br/>• Implemented internal worker route `POST /internal/audit-mailbox` guarded by `requireApiKey`.<br/>• Exported helper functions for testability. |
| `supabase/functions/sync-email-account/index.ts` | Modified | • Replaced fake stub with end-to-end integration orchestrator.<br/>• Authenticates user JWT and verifies mailbox ownership.<br/>• Decrypts refresh token from `connected_mailbox_tokens` via dedicated AES-256-GCM.<br/>• Dispatches authenticated job to Node worker via `POST /internal/audit-mailbox` with `X-API-Key`.<br/>• Handles token rotation (`rotatedRefreshToken`) and re-encrypts updated tokens.<br/>• Handles revoked consent (`status: "token_revoked"`), transitioning account status to `revoked`.<br/>• Deduplicates messages via SHA-256 fingerprints and upserts into `public.email_scan_results`.<br/>• Updates `last_sync_cursor` and `last_successful_sync_at`. |
| `supabase/functions/disconnect-email-account/index.ts` | Modified | • Added upstream Google OAuth token revocation (`https://oauth2.googleapis.com/revoke`).<br/>• Added call to `POST ${MAIL_SERVICE_URL}/oauth/disconnect` with `X-API-Key` to purge any residual worker in-memory caches.<br/>• Preserves transactional notification alerts to verified users. |
| `dashboard/src/lib/supabase.ts` | Modified | • Eliminated unauthenticated browser-to-worker direct fetch calls in `LocalMockClient`.<br/>• Returned explicit diagnostic guidance when running in mock demo mode.<br/>• Maintained transparent pass-through to live Supabase Edge Functions when `isLiveSupabaseConfigured` is enabled. |
| `dashboard/src/components/EmailConnections.tsx` | Modified | • Aligned manual sync handler with `sync-email-account` response schema.<br/>• Added automated account reloading on sync failure or revocation to reflect real-time status in UI.<br/>• Extracted detailed Edge Function error messages from `FunctionsHttpError` contexts. |
| `supabase/migrations/20261021000000_phase3_mailbox_sync_cursor.sql` | **New** | • Added `last_sync_cursor TEXT` column to `public.connected_email_accounts`.<br/>• Added index `idx_connected_email_status` on `connection_status`.<br/>• Added index `idx_connected_email_last_sync` on `last_successful_sync_at`.<br/>• Included documented rollback script (UNAPPLIED). |
| `tests/phase3_unified_integration.test.js` | **New** | • 23 automated integration tests verifying worker security, direct token refresh, token rotation, revoked consent, Gmail History sync, Outlook delta sync, heuristic rules, and SHA-256 fingerprint deduplication. |
| `audit/phase-3/PHASE_3_EXECUTION_REPORT.md` | **New** | • Comprehensive Phase 3 architecture, API contract, migration, cloud setup, and execution documentation. |

---

## 3. Node Mail Worker API Contract: `POST /internal/audit-mailbox`

### Endpoint Specification
- **Path:** `/internal/audit-mailbox`
- **Method:** `POST`
- **Access Policy:** Internal Server-to-Server Only (Called exclusively by Supabase Edge Functions)
- **Authentication:** Mandatory `X-API-Key` header matching server `MAIL_SERVICE_API_KEY` (or `Authorization: Bearer <API_KEY>`)

### Request Headers
```http
POST /internal/audit-mailbox HTTP/1.1
Host: mail-service.internal:8787
Content-Type: application/json
X-API-Key: <MAIL_SERVICE_API_KEY>
```

### Request Body Schema
```json
{
  "userId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "accountId": "7b1341c2-3e21-4f91-8854-e40df83cb1a4",
  "provider": "gmail",
  "emailAddress": "victim@example.com",
  "refreshToken": "1//04mock_decrypted_refresh_token",
  "cursor": "10549210",
  "maxResults": 20
}
```

| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `userId` | `string` | No | Tenant user ID for audit logging and correlation. |
| `accountId` | `string` | No | Connected account UUID in Supabase database. |
| `provider` | `string` | **Yes** | Must be `"gmail"` or `"outlook"`. |
| `emailAddress` | `string` | **Yes** | Target mailbox email address. |
| `refreshToken` | `string` | **Yes** | Decrypted OAuth refresh token. |
| `cursor` | `string \| null` | No | Incremental cursor (`historyId` for Gmail, delta URL for Outlook). |
| `maxResults` | `number` | No | Batch size limit (min: 1, max: 50, default: 20). |

---

### Response Schemas

#### 1. Success (200 OK)
```json
{
  "success": true,
  "status": "connected",
  "provider": "gmail",
  "email": "victim@example.com",
  "messagesAudited": 1,
  "scannedMessages": [
    {
      "provider_message_id": "184d0b1a92e104f2",
      "sender_address": "PayPal Security <alerts@suspicious-bank-login.xyz>",
      "subject_redacted": "Urgent: Account Suspension Notice",
      "risk_score": 90,
      "risk_level": "critical",
      "detection_method": "rules",
      "indicators": [
        {
          "indicator_type": "SENDER_IMPERSONATION",
          "description": "Sender displays brand 'PAYPAL' but originates from untrusted domain 'alerts@suspicious-bank-login.xyz'",
          "severity": "critical"
        },
        {
          "indicator_type": "URGENT_EXTORTION",
          "description": "Aggressive urgency wording threatening account suspension or service termination",
          "severity": "high"
        }
      ],
      "explanation": "High-risk scam indicators detected in message headers and content.",
      "recommended_actions": [
        "Do not click links or reply to this email.",
        "Mark as Phishing in your email provider."
      ],
      "scanned_at": "2026-11-22T21:00:00.000Z"
    }
  ],
  "nextCursor": "10549420",
  "rotatedRefreshToken": null
}
```

#### 2. Revoked Consent / Expired Refresh Token (200 OK)
When upstream provider returns `invalid_grant` or `unauthorized_client`:
```json
{
  "success": false,
  "status": "token_revoked",
  "error": "Mailbox refresh token has expired or consent was revoked by provider.",
  "provider": "gmail",
  "email": "victim@example.com"
}
```

#### 3. Provider Rate Limit (429 Too Many Requests)
```json
{
  "success": false,
  "status": "rate_limited",
  "error": "Upstream provider rate limit reached. Please retry after a brief delay.",
  "retryable": true
}
```

#### 4. Provider Error (502 Bad Gateway)
```json
{
  "success": false,
  "status": "provider_error",
  "error": "Upstream integration error: Google API connection reset",
  "retryable": true
}
```

---

## 4. Manual Cloud Configuration Guides

### A. Google Cloud Console (Gmail API Integration)

1. **Create or Select Google Cloud Project:**
   - Navigate to [Google Cloud Console](https://console.cloud.google.com/).
   - Create project `ScamShield-Production` (or staging equivalent).
2. **Enable Gmail API:**
   - In APIs & Services → Library, search for **Gmail API**.
   - Click **Enable**.
3. **Configure OAuth Consent Screen:**
   - User Type: **External**.
   - App Name: `ScamShield Defender`.
   - User Support Email & Developer Contact: SOC / Security team contact.
   - **Scopes to Request (Strictly Read-Only):**
     - `https://www.googleapis.com/auth/gmail.readonly` — View email messages and settings (read-only).
     - `https://www.googleapis.com/auth/userinfo.email` — View your email address.
     - `openid` — Authenticate identity.
     *(Invariant: Never request write scopes such as `mail.google.com` or `gmail.modify`)*.
4. **Create OAuth 2.0 Client Credentials:**
   - APIs & Services → Credentials → **Create Credentials** → **OAuth client ID**.
   - Application type: **Web application**.
   - Name: `ScamShield Web & Edge Client`.
   - **Authorized JavaScript Origins:**
     - `https://scamshield.example.com` (Production Dashboard)
     - `http://localhost:5174` (Local Development)
   - **Authorized Redirect URIs:**
     - `https://<YOUR_SUPABASE_PROJECT_ID>.supabase.co/functions/v1/complete-email-oauth`
     - `https://scamshield.example.com/` (Dashboard direct callback)
     - `http://localhost:5174/` (Local test callback)
5. **Publishing Status & Verification:**
   - While in Testing mode, add authorized test Gmail accounts under **Test Users**.
   - For production, submit OAuth verification with a YouTube walkthrough demonstrating read-only phishing detection.

---

### B. Microsoft Entra ID (Microsoft Graph Outlook Integration)

1. **Register Application in Microsoft Entra Admin Center:**
   - Navigate to [Microsoft Entra Admin Center](https://entra.microsoft.com/) → Applications → **App registrations**.
   - Click **New registration**.
   - Name: `ScamShield Mailbox Defender`.
   - Supported Account Types: **Accounts in any organizational directory (Any Microsoft Entra ID tenant - Multitenant) and personal Microsoft accounts (e.g. Skype, Xbox, Outlook.com)**.
2. **Configure Authentication:**
   - Platform: **Web**.
   - **Redirect URIs:**
     - `https://<YOUR_SUPABASE_PROJECT_ID>.supabase.co/functions/v1/complete-email-oauth`
     - `https://scamshield.example.com/`
     - `http://localhost:5174/`
   - Implicit grant and hybrid flows: Leave both **ID tokens** and **Access tokens** unchecked (ScamShield uses standard Authorization Code flow with PKCE).
3. **Configure API Permissions (Delegated Permissions):**
   - Click **API permissions** → **Add a permission** → **Microsoft Graph** → **Delegated permissions**.
   - Add the following permissions:
     - `Mail.Read` — Read user mail.
     - `offline_access` — Maintain access to data you have given it access to (allows issuing refresh tokens).
     - `User.Read` — Sign in and read user profile.
     - `openid` & `email` — View users' basic profile and email address.
   - Click **Add permissions**. (Admin consent is not required for personal accounts; organizational users may require admin consent depending on tenant policies).
4. **Create Client Secret:**
   - Certificates & secrets → **New client secret**.
   - Description: `ScamShield Mail Worker Secret 2026`.
   - Set expiry (e.g. 180 or 365 days).
   - Copy the secret **Value** immediately into secure vault/deployment environment (`MICROSOFT_CLIENT_SECRET`).

---

## 5. Token Cache Transition & Deprecation Plan

Historically, `mail-service` stored tokens in a local JSON file (`mail-service/.token_cache.json`). In Phase 3, this file has been completely replaced by Supabase PostgreSQL table `public.connected_mailbox_tokens` using dedicated AES-256-GCM encryption.

### Deprecation Strategy:
1. **Stateless Worker Operation:** The new worker endpoint `POST /internal/audit-mailbox` does not read or write `.token_cache.json`. Decrypted tokens are held in volatile memory only for the duration of the HTTP request.
2. **One-Time Migration Script (Optional for Legacy Installs):**
   A one-time migration utility can read legacy entries from `.token_cache.json`, decrypt via `TOKEN_ENCRYPTION_KEY`, and upsert into `public.connected_mailbox_tokens` in Supabase before permanently deleting the file.
3. **Repository Hygiene:** `.token_cache.json` and `.token_cache.json.enc` remain permanently excluded in `.gitignore` and `mail-service/.gitignore`.

---

## 6. Required Environment Variables Reference

*(Variable names and purposes only — no secrets or keys are printed)*

### Supabase Edge Functions (`supabase/.env` / Supabase Vault)
- `SUPABASE_URL`: Fully qualified Supabase project URL (`https://<project-ref>.supabase.co`).
- `SUPABASE_SERVICE_ROLE_KEY`: Supabase service role key (required for Edge Functions to access `connected_mailbox_tokens`).
- `TOKEN_ENCRYPTION_KEY`: Exactly 32 bytes represented as 64 hexadecimal characters for AES-256-GCM envelope encryption.
- `MAIL_SERVICE_URL`: URL of the Node mail worker service (`https://mail-service.internal` or `http://localhost:8787`).
- `MAIL_SERVICE_API_KEY`: High-entropy shared secret header for server-to-server worker authentication.
- `GOOGLE_CLIENT_ID`: Google OAuth 2.0 Client ID.
- `GOOGLE_CLIENT_SECRET`: Google OAuth 2.0 Client Secret.
- `MICROSOFT_CLIENT_ID`: Microsoft Entra Application (Client) ID.
- `MICROSOFT_CLIENT_SECRET`: Microsoft Entra Client Secret.
- `MICROSOFT_TENANT_ID`: Microsoft Entra Tenant ID (`common` for multi-tenant and personal accounts).

### Node Mail Worker (`mail-service/.env`)
- `PORT`: Service listen port (default: `8787`).
- `MAIL_SERVICE_API_KEY`: Server-to-server API key matching Edge Functions.
- `TOKEN_ENCRYPTION_KEY`: Dedicated 64-hex AES-256-GCM key.
- `ALLOWED_ORIGINS`: Comma-separated list of strictly allowed origins (e.g. `https://scamshield.example.com,http://localhost:5174`).
- `GOOGLE_CLIENT_ID`: Google OAuth 2.0 Client ID (for direct refresh).
- `GOOGLE_CLIENT_SECRET`: Google OAuth 2.0 Client Secret (for direct refresh).
- `MICROSOFT_CLIENT_ID`: Microsoft Entra Client ID (for direct refresh).
- `MICROSOFT_CLIENT_SECRET`: Microsoft Entra Client Secret (for direct refresh).
- `MICROSOFT_TENANT_ID`: Microsoft Tenant ID (`common`).
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`: Transactional alert SMTP credentials.

### React Dashboard (`dashboard/.env`)
- `VITE_SUPABASE_URL`: Supabase project URL.
- `VITE_SUPABASE_ANON_KEY`: Supabase anonymous client key.
- `VITE_GOOGLE_CLIENT_ID`: Google OAuth Client ID (for PKCE initialization).
- `VITE_MICROSOFT_CLIENT_ID`: Microsoft OAuth Client ID (for PKCE initialization).

---

## 7. Database Migration Status

The database migration has been authored and placed in the project repository:
- **Migration Path:** [20261021000000_phase3_mailbox_sync_cursor.sql](file:///c:/vs%20code/scamshield-extension/supabase/migrations/20261021000000_phase3_mailbox_sync_cursor.sql)
- **Status:** **UNAPPLIED** (In accordance with strict prompt instructions: *"Do not apply migrations to a live database. Prepare unapplied SQL files only."*)
- **Rollback SQL:**
  ```sql
  DROP INDEX IF EXISTS public.idx_connected_email_status;
  DROP INDEX IF EXISTS public.idx_connected_email_last_sync;
  ALTER TABLE public.connected_email_accounts DROP COLUMN IF EXISTS last_sync_cursor;
  ```

---

## 8. Automated Test Execution Evidence

All test suites were executed sequentially via Node's native test runner (`node --test`).

```
Executing:
node --test tests/phase2_security_hardening.test.js tests/mail_service.test.js tests/phase4_email_integrations.test.js tests/phase3_unified_integration.test.js
```

### Comprehensive Results Summary:
- **Total Tests:** 67
- **Passed:** 65
- **Failed:** 0
- **Skipped:** 2 (`P4-04a` and `P4-04b` skipped intentionally in non-live mode because live SMTP network access is disabled in hermetic CI)
- **Duration:** 1002.2 ms

### Breakdown by Suite:
1. `tests/phase3_unified_integration.test.js`: **23/23 PASSED**
   - Section 1: Worker Security & Validation (4/4 passed)
   - Section 2: Direct Token Refresh & Token Rotation (3/3 passed)
   - Section 3: Gmail Incremental Synchronization (3/3 passed)
   - Section 4: Microsoft Graph Delta Synchronization (2/2 passed)
   - Section 5: End-to-End Worker Orchestration (2/2 passed)
   - Section 6: Heuristic Rules & SHA-256 Fingerprint Invariants (3/3 passed)
2. `tests/phase2_security_hardening.test.js`: **19/19 PASSED**
   - API key enforcement, timing-safe checks, CORS strict origins, 64-hex key validation, RLS tenant isolation.
3. `tests/mail_service.test.js`: **13/13 PASSED**
   - Email templates, HTML escaping, sendMail parameter validation, rate limiting, encryption tampering resistance.
4. `tests/phase4_email_integrations.test.js`: **10/12 PASSED (2 intentionally skipped)**
   - Minimal OAuth scopes, PKCE S256 verification, token rotation persistence, revoked consent handling, atomic challenges.

---

## 9. Remaining Limitations & Phase 4 Boundary

1. **AI Scam Detection:** Phase 3 focused strictly on backend unification, authorization, and mailbox synchronization. Email messages are currently audited using deterministic heuristic rules (sender spoofing, urgency, credential harvesting, raw IP links). Phase 4 will introduce Gemini AI scoring and hybrid inference improvements.
2. **Live Database Application:** Migration `20261021000000_phase3_mailbox_sync_cursor.sql` remains unapplied and must be deployed to Supabase by the database administrator.
3. **Provider App Verification:** Google Cloud verification is required before opening Gmail OAuth to public, unlisted users outside the authorized test user list.
