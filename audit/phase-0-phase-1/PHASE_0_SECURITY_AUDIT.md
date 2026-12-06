# ScamShield — Phase 0 Security & Environment Baseline Audit

**Audit Date:** November 22, 2026  
**Auditor:** Antigravity / Senior Application Security & Systems Engineer  
**Audit Standard:** Gravitas Reliability Runtime (Phase 0 Baseline)  
**Execution Mode:** Read-Only Static & Architectural Analysis (Zero Source Alterations)  
**Classification:** Confidential Security Evaluation  

---

## 1. Executive Summary

This security audit conducted a thorough, read-only inspection of the ScamShield codebase across all five tiers:
1. Chrome Extension (`extension/`)
2. Web Dashboard (`dashboard/`)
3. Edge Compute Layer (`supabase/functions/`)
4. Mailbox Integration Service (`mail-service/`)
5. Database & Security Model (`supabase/migrations/`)

### Key Security Findings:
- **CRITICAL Vulnerability (CVSS 9.1) — Mail-Service CORS & Auth Bypass:** In `mail-service/src/server.js`, an origin check permits any origin ending in `.vercel.app`, `.onrender.com`, or beginning with `chrome-extension://`. Crucially, `requireApiKey` explicitly bypasses authentication if `isAllowedOrigin` evaluates to `true`. This allows **any third-party website on Vercel/Render or any browser extension** to invoke sensitive endpoints (`/send`, `/oauth/exchange-token`, `/oauth/sync-mailbox`) without presenting an API key or bearer token.
- **CRITICAL Cryptographic Key Divergence:** Encryption of OAuth refresh tokens in Edge Functions (`supabase/functions/_shared/crypto.ts`) falls back to `SUPABASE_SERVICE_ROLE_KEY` if `TOKEN_ENCRYPTION_KEY` is not explicitly set. However, `mail-service/src/server.js` falls back to `MAIL_SERVICE_API_KEY`. If `TOKEN_ENCRYPTION_KEY` is omitted, tokens encrypted by one backend cannot be decrypted by the other, resulting in silent authentication failures.
- **HIGH — Dual Architectural Divergence & Token Cache Invalidation:** `mail-service` persists raw refresh tokens in a plain JSON file (`mail-service/.token_cache.json`) on container disk, keyed by unhashed email address. Disconnecting an account via `disconnect-email-account` removes database records from Supabase `connected_mailbox_tokens` but leaves the active refresh token alive on disk in `mail-service`.
- **HIGH — Service-Role Key Omnipresence:** Almost all Edge Functions instantiate Supabase clients using `SUPABASE_SERVICE_ROLE_KEY`. This bypasses Row Level Security (RLS) entirely at the database boundary, placing sole reliance for cross-user tenant isolation on procedural TypeScript query parameters (`.eq("user_id", userId)`).
- **MEDIUM — Environment Naming Inconsistencies:** Widespread variable name mismatches exist between services (`AI_API_KEY` vs `GEMINI_API_KEY`, `AZURE_CLIENT_ID` vs `MICROSOFT_CLIENT_ID`, and frontend `VITE_GOOGLE_CLIENT_ID` referenced inside backend code).

---

## 2. Complete Project & Asset Inventory (Task 1)

The ScamShield repository contains multiple distinct subsystems, deployment manifests, and configuration surfaces.

### Directory Inventory & Asset Classification

| Subsystem Path | Runtime / Framework | Sensitivity Level | Description & Responsibilities |
| :--- | :--- | :--- | :--- |
| `extension/` | Chrome MV3 (Vanilla JS, HTML, CSS) | Public Client | Browser extension popup, background service worker, content scripts, local heuristics rules engine, and WebAssembly Tesseract OCR. |
| `dashboard/` | React 18, Vite, Tailwind CSS, TypeScript | Public Client | Web dashboard for scan history, threat intelligence metrics, and mailbox OAuth connection management. |
| `mail-service/` | Node.js 18, Express, Google APIs, MSAL | Private Service | Backend proxy for Gmail API, Microsoft Graph API, and transactional SMTP alerts. Deployed on Render. |
| `supabase/functions/` | Deno, TypeScript, Supabase Edge | Privileged Backend | Serverless functions for OAuth orchestration, AI scam analysis (Gemini), feedback, and notifications. |
| `supabase/migrations/` | PostgreSQL (v15+) | Privileged Schema | Schema definitions, triggers, constraints, indexes, and Row Level Security policies. |
| `ml/` | Python / TensorFlow.js / Node.js | Tooling / Offline | Training pipelines, evaluation datasets, and quantized client model artifacts (disabled in prod). |
| `tests/` | Node.js Test Runner (`node:test`) | Quality Assurance | Contract tests, unit tests, mock suites, and simulated integration runners. |
| `scripts/` | Shell, PowerShell, Node.js | DevOps / Utilities | Local testing scripts, mock servers, and build helpers. |
| `docs/` | Markdown | Documentation | Architectural notes, release specifications, and testing reports. |

### Discovered Configuration & Runtime Artifacts
- **Active Environment Files:** `.env` (root), `dashboard/.env`, `dashboard/.env.local`, `mail-service/.env`, `mail-service/.env.example`.
- **Token Cache File:** `mail-service/.token_cache.json` (persists mailbox refresh tokens locally).
- **Build Artifacts:** `dashboard/dist/` (compiled frontend SPA), `extension/dist/` or bundled zip archives.
- **Deployment Manifests:** `render.yaml` (specifies Render service configuration for `mail-service`).

---

## 3. Environment Variable & Secret Inventory (Task 2)

An automated scan of all source files, scripts, and environment files revealed the following complete inventory:

### Environment Variable Matrix

| Variable Name | Declared Files | Primary Consumers | Scope | Required? | Usage Consistency & Exposure Risk |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SUPABASE_URL` | Root `.env`, `dashboard/.env`, `mail-service/.env` | Edge Functions, `dashboard/src/lib/supabase.ts`, `mail-service/src/server.js` | Server & Client | Required | **Consistent.** In dashboard exposed via `VITE_SUPABASE_URL`. Non-secret. |
| `SUPABASE_ANON_KEY` | Root `.env`, `dashboard/.env` | `dashboard/src/lib/supabase.ts`, Edge Functions | Public Client | Required | **Consistent.** In dashboard exposed via `VITE_SUPABASE_ANON_KEY`. Safe for client. |
| `SUPABASE_SERVICE_ROLE_KEY` | Root `.env`, `mail-service/.env` | All Edge Functions, `mail-service/src/server.js` | **Server-Only** | Required | **CRITICAL SENSITIVITY.** Must NEVER be exposed to browser or extension. Overrides RLS. Used consistently across backend. |
| `TOKEN_ENCRYPTION_KEY` | Root `.env`, `mail-service/.env` | `_shared/crypto.ts`, `mail-service/src/server.js` | **Server-Only** | Required | **CRITICAL SENSITIVITY.** 256-bit AES-GCM hex key. Inconsistent fallback chains identified (see Task 3). |
| `AI_API_KEY` | Root `.env` | `supabase/functions/analyze-scam/index.ts`, `generate-insights` | **Server-Only** | Required | **Inconsistent naming.** Code contains fallbacks: `Deno.env.get("AI_API_KEY") \|\| Deno.env.get("GEMINI_API_KEY")`. |
| `GEMINI_API_KEY` | Root `.env` | `supabase/functions/analyze-scam/index.ts` | **Server-Only** | Optional/Alt | Alias for `AI_API_KEY`. Google Gemini 1.5 Flash endpoint key. |
| `GOOGLE_CLIENT_ID` | Root `.env`, `mail-service/.env` | `start-email-oauth`, `complete-email-oauth`, `mail-service` | Server & Client | Required | **Inconsistent.** Frontend exposes `VITE_GOOGLE_CLIENT_ID`. In `mail-service`, code incorrectly checks `process.env.VITE_GOOGLE_CLIENT_ID` instead of `GOOGLE_CLIENT_ID`. |
| `GOOGLE_CLIENT_SECRET` | Root `.env`, `mail-service/.env` | `complete-email-oauth`, `mail-service/src/server.js` | **Server-Only** | Required | **CRITICAL SENSITIVITY.** Google OAuth client secret. Never expose. |
| `MICROSOFT_CLIENT_ID` | Root `.env` | `start-email-oauth`, `complete-email-oauth` | Server & Client | Required | **Inconsistent naming.** Mail service references `AZURE_CLIENT_ID` instead of `MICROSOFT_CLIENT_ID`. |
| `MICROSOFT_CLIENT_SECRET` | Root `.env` | `complete-email-oauth` | **Server-Only** | Required | **Inconsistent naming.** Mail service references `AZURE_CLIENT_SECRET`. |
| `AZURE_CLIENT_ID` | `mail-service/.env` | `mail-service/src/server.js` | **Server-Only** | Required | Alias for `MICROSOFT_CLIENT_ID`. |
| `AZURE_CLIENT_SECRET` | `mail-service/.env` | `mail-service/src/server.js` | **Server-Only** | Required | Alias for `MICROSOFT_CLIENT_SECRET`. |
| `MAIL_SERVICE_API_KEY` | Root `.env`, `mail-service/.env` | `_shared/emailSender.ts`, `mail-service/src/server.js` | **Server-Only** | Required | Shared secret between Supabase Edge Functions and Render mail-service container. |
| `SMTP_HOST` | `mail-service/.env` | `mail-service/src/mailer.js` | **Server-Only** | Optional | Outbound SMTP relay configuration. |
| `SMTP_PORT` | `mail-service/.env` | `mail-service/src/mailer.js` | **Server-Only** | Optional | Standard SMTP port (587 / 465). |
| `SMTP_USER` | `mail-service/.env` | `mail-service/src/mailer.js` | **Server-Only** | Optional | SMTP username / auth identity. |
| `SMTP_PASS` | `mail-service/.env` | `mail-service/src/mailer.js` | **Server-Only** | Optional | **SENSITIVE.** SMTP password. |
| `VITE_MAIL_SERVICE_URL` | `dashboard/.env` | `dashboard/src/lib/supabase.ts` | Public Client | Required | URL to mail-service (`http://localhost:8787` or Render endpoint). |

---

## 4. Token-Cache Investigation & Cryptographic Deficiencies (Task 3)

The project handles sensitive OAuth 2.0 refresh tokens granting access to users' Gmail and Outlook mailboxes. The inspection revealed severe architectural fractures and cryptographic vulnerabilities in how these tokens are managed.

### A. The Competing Storage Split
ScamShield contains two completely disconnected token persistence models:
1. **Model A (Supabase Database):** `supabase/functions/complete-email-oauth` stores encrypted tokens in PostgreSQL table `public.connected_mailbox_tokens`.
2. **Model B (Local Disk JSON):** `mail-service/src/server.js` persists tokens in `mail-service/.token_cache.json` on the application server's local file system.

```
Model A: User OAuth -> complete-email-oauth -> PostgreSQL [connected_mailbox_tokens]
Model B: Dashboard Mock -> /oauth/exchange-token -> Local Disk [.token_cache.json]
```

### B. Cryptographic Key Derivation & Dangerous Fallbacks
Both subsystems implement AES-256-GCM encryption with 12-byte initialization vectors (IV) and 16-byte authentication tags. However, their secret key resolution mechanisms diverge critically:

**1. Supabase Edge Functions (`supabase/functions/_shared/crypto.ts`):**
```typescript
const secret = Deno.env.get("TOKEN_ENCRYPTION_KEY") || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "scamshield-default-secret-key-32b";
```
- **Flaw:** If `TOKEN_ENCRYPTION_KEY` is not explicitly set in the Supabase secret store, it silently falls back to `SUPABASE_SERVICE_ROLE_KEY`.

**2. Mail-Service (`mail-service/src/server.js`):**
```javascript
const ENCRYPTION_KEY = process.env.TOKEN_ENCRYPTION_KEY || process.env.MAIL_SERVICE_API_KEY || 'default-secret-key-change-in-production';
```
- **Flaw:** If `TOKEN_ENCRYPTION_KEY` is not set in `mail-service/.env`, it falls back to `MAIL_SERVICE_API_KEY`.
- **Impact:** When both services operate with defaults or with their primary service keys, tokens encrypted by Edge Functions CANNOT be decrypted by `mail-service`, resulting in immediate `AuthenticationError: Tag mismatch` or invalid key size exceptions.
- **Default Hardcoded Secret Danger:** Both codebases contain hardcoded fallback strings (`scamshield-default-secret-key-32b` and `default-secret-key-change-in-production`). If environment variables are missing during deployment, secrets will be encrypted using publicly known strings!

### C. File-Based Token Cache Vulnerabilities
`mail-service/.token_cache.json` exhibits multiple high-risk flaws:
1. **Plaintext Identification:** Tokens are keyed directly by raw user email address (`[user_email]: { token, iv, tag, provider }`), enabling immediate enumeration of all connected users from the file structure alone.
2. **Ephemeral Disk Data Loss:** On container platforms like Render, the container file system is ephemeral. Any service restart, redploy, or autoscaling cycle completely obliterates `.token_cache.json`, silently revoking user connections without database awareness.
3. **Orphaned Credentials on Disconnect:** When a user calls `disconnect-email-account`, the Edge Function deletes the database row in `connected_mailbox_tokens` and marks the status in `connected_email_accounts` as `revoked`. It **never notifies `mail-service`**. As a result, the refresh token remains active and stored on disk in `mail-service/.token_cache.json`.

---

## 5. Git History & Repository Hygiene Audit (Task 4)

A comprehensive audit of the Git tree, `.gitignore`, and commit logs was conducted.

### Findings:
1. **Commit History (`git log`):**
   - Head commit: `2680d3c`
   - Remote URL: `https://github.com/iamshekhark/ScamSheild.git`
   - No committed live private keys, JWT secrets, or production `.env` files were detected in checked-in source files.
2. **`.gitignore` Coverage:**
   - Properly ignores `.env`, `.env.local`, `*.pem`, `*.key`, `node_modules/`, `dist/`.
   - **Defect Found:** `mail-service/.token_cache.json` is explicitly listed in `mail-service/.gitignore`, but root `.gitignore` did not explicitly list `.token_cache.json`. Any accidental creation of a token cache in the root or another subdirectory risks unmonitored git staging.

---

## 6. Distribution & Release Artifact Audit (Task 5)

An inspection was performed on packaging configurations (`extension/manifest.json`, `package.json`, Vite configuration):
- **Source Maps:** Vite build configurations in `dashboard/vite.config.ts` do not disable source maps in production builds. While acceptable for non-sensitive public clients, source maps could reveal developer file paths and internal API route structures.
- **Bundled Secrets Check:** The Chrome Extension manifest (`extension/manifest.json`) and scripts contain zero hardcoded API keys. All communication with backend endpoints uses runtime token headers.
- **Release Verification:** Build scripts in `package.json` correctly package the `extension/` directory into release zips without bundling root `.env` or development scratch directories.

---

## 7. Safe Credential-Rotation Guide (Task 6)

Because production or staging credentials must never be automatically rotated by AI agents, this section defines the authoritative procedure for human operators to rotate compromised or cycled credentials safely.

### Credential Rotation Runbook

```
+--------------------------------------------------------------------------------+
| OPERATOR WARNING: Execute rotations during scheduled maintenance windows.      |
| Never execute script-driven bulk credential destruction.                       |
+--------------------------------------------------------------------------------+
```

#### Step 1: Token Encryption Key (`TOKEN_ENCRYPTION_KEY`) Rotation
1. **Generate New Secret:** Generate a cryptographically secure 256-bit hex key:
   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
2. **Dual-Key Transition Phase:** Update `_shared/crypto.ts` and `mail-service` to support `TOKEN_ENCRYPTION_KEY_OLD` (for decryption) alongside `TOKEN_ENCRYPTION_KEY_NEW` (for encryption).
3. **Batch Re-Encryption Script:** Execute an offline database migration script that reads all rows in `connected_mailbox_tokens`, decrypts with old key, re-encrypts with new key, and updates `token_encryption_version = 'v2'`.
4. **Decommission Old Key:** Remove `TOKEN_ENCRYPTION_KEY_OLD` from Supabase and Render environment variables.

#### Step 2: Supabase Service Role Key (`SUPABASE_SERVICE_ROLE_KEY`) Rotation
1. Open the **Supabase Dashboard** -> **Project Settings** -> **API**.
2. Under **Project API Keys**, generate a new `service_role` secret.
3. Update environment variables in:
   - Supabase Edge Functions: `supabase secrets set SUPABASE_SERVICE_ROLE_KEY=<NEW_KEY>`
   - Render Mail Service Environment: Update `SUPABASE_SERVICE_ROLE_KEY` in Render dashboard.
4. Revoke the retired service key in the Supabase Dashboard.

#### Step 3: Google Cloud OAuth Secret (`GOOGLE_CLIENT_SECRET`) Rotation
1. Log in to **Google Cloud Console** -> **APIs & Services** -> **Credentials**.
2. Select the ScamShield OAuth 2.0 Client ID.
3. Click **Add Secret** to generate a secondary client secret.
4. Deploy the new client secret to Supabase (`GOOGLE_CLIENT_SECRET`) and Render.
5. Verify that token exchange succeeds.
6. Delete the old secret in Google Cloud Console.

#### Step 4: Microsoft Entra ID Secret (`MICROSOFT_CLIENT_SECRET`) Rotation
1. Log in to **Microsoft Entra Admin Center** (Azure Portal) -> **App registrations**.
2. Select ScamShield -> **Certificates & secrets** -> **Client secrets** -> **New client secret**.
3. Deploy new secret value to Supabase secrets (`MICROSOFT_CLIENT_SECRET`) and Render (`AZURE_CLIENT_SECRET`).
4. Delete expired or compromised secret from Azure Portal.

#### Step 5: Gemini AI Key (`GEMINI_API_KEY` / `AI_API_KEY`) Rotation
1. Log in to **Google AI Studio** -> **Get API key**.
2. Create a new key.
3. Execute `supabase secrets set AI_API_KEY=<NEW_KEY> GEMINI_API_KEY=<NEW_KEY>`.
4. Delete the previous API key in Google AI Studio.

---

## 8. Critical CORS & Authentication Bypass Audit (Task 7)

A severe architectural vulnerability was uncovered in `mail-service/src/server.js`:

### The Vulnerable Code (`mail-service/src/server.js:50-74, 113-122`)
```javascript
function isAllowedOrigin(origin) {
  if (!origin) return false;
  if (ALLOWED_ORIGINS.includes(origin)) return true;
  if (origin.endsWith('.onrender.com') || origin.endsWith('.vercel.app')) {
    return true; // <-- VULNERABILITY: Permissive suffix match
  }
  if (origin.startsWith('chrome-extension://')) {
    return true; // <-- VULNERABILITY: Any extension accepted
  }
  return false;
}

function requireApiKey(req, res, next) {
  const origin = req.headers.origin;
  // If the request originates from an allowed web or extension origin, bypass API key!
  if (isAllowedOrigin(origin)) {
    return next(); // <-- CRITICAL SECURITY BYPASS!
  }
  ...
}
```

### Attack Vector Analysis
1. **Malicious Vercel / Render Tenant:** Any attacker can deploy a free application on Vercel (`attacker.vercel.app`) or Render (`attacker.onrender.com`). A script running on that site can make cross-origin `fetch()` requests directly to ScamShield's `mail-service`.
2. **Malicious Browser Extension:** Any extension installed in any Chromium browser (`chrome-extension://<any_id>`) can communicate directly with the mail service.
3. **Exploitation Impact:**
   - Attacker calls `/send-verification-code` or `/send` to turn ScamShield's mailer into a spam relay.
   - Attacker calls `/oauth/sync-mailbox` to trigger resource exhaustion or extract audited emails.
   - Attacker calls `/oauth/exchange-token` with stolen authorization codes.

### Remediation Required in Phase 2
1. **Strict Origin Whitelist:** Replace substring matches with an explicit, configurable array of production domain origins (`ALLOWED_ORIGINS` containing only the specific verified production domain, e.g., `https://scamshield.vercel.app` and specific extension ID).
2. **Never Bypass Authentication Based on CORS Headers:** `Origin` is a browser-enforced header and provides zero cryptographic authentication. Web requests must be authenticated using verified **Supabase JWTs** (`Bearer <token>`) validated via Supabase Auth, while service-to-service requests must present `X-API-Key: <MAIL_SERVICE_API_KEY>`.

---

## 9. Phase 0 Audit Verdict

| Workstream | Status | Risk Level | Remediations Scheduled |
| :--- | :--- | :--- | :--- |
| Environment Baseline | Inspected | Medium | Normalize variable names across services in Phase 2. |
| Token Security | Fractured | **CRITICAL** | Eliminate `.token_cache.json`, unify storage in PostgreSQL. |
| Cryptography | Flawed Fallbacks | **CRITICAL** | Remove fallback to service-role/API keys; enforce strict 32-byte key. |
| Mail-Service Auth | Insecure | **CRITICAL** | Rewrite CORS and require Supabase JWT authentication. |
| Git & Release Hygiene | Clean | Low | Add root `.gitignore` hardening for token caches. |

**Audit Status:** Phase 0 Completed Successfully (Zero modifications to existing files).
