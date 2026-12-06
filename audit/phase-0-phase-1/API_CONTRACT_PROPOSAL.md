# ScamShield — Unified API Contract & Observability Specification

**Specification Date:** November 22, 2026  
**Auditor:** Antigravity / Senior Systems Architect  
**Standard:** Gravitas Reliable API Contracts (Phase 1 Baseline)  
**Target Runtimes:** Supabase Edge Functions (Deno), Node.js Mail Worker, Web Dashboard, Chrome MV3  
**Classification:** Definitive Technical Specification  

---

## 1. Overview & Architectural Boundary

This document defines the canonical, unified contract for all backend and integration services in ScamShield. 

### Core Principles
1. **Single Public Gateway:** Clients (Web Dashboard and Chrome Extension) communicate **exclusively** with Supabase Edge Functions over HTTPS.
2. **Standardized Authentication:** Every client request must carry an authenticated user session in the HTTP Authorization header (`Authorization: Bearer <supabase_jwt>`).
3. **Internal Worker Security:** Calls between Supabase Edge Functions and the background mail-service worker must authenticate using mutual TLS and the shared secret header (`X-API-Key: <MAIL_SERVICE_API_KEY>`).
4. **Uniform Response & Error Envelopes:** Every response adheres strictly to standardized JSON envelopes with predictable HTTP status codes.

---

## 2. Standard Envelopes & Types

### A. Success Envelope
```typescript
export interface ApiResponse<T> {
  success: true;
  data: T;
  meta: {
    requestId: string;
    timestamp: string; // ISO 8601 UTC
    version: string;
  };
}
```

### B. Standardized Error Envelope
```typescript
export type ErrorCode =
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "TOKEN_EXPIRED"
  | "TOKEN_REVOKED"
  | "PROVIDER_ERROR"
  | "RATE_LIMITED"
  | "INVALID_INPUT"
  | "RESOURCE_NOT_FOUND"
  | "INTERNAL_ERROR";

export interface ApiErrorResponse {
  success: false;
  error: {
    code: ErrorCode;
    message: string;
    details?: Record<string, unknown>;
    retryable: boolean;
    timestamp: string;
  };
}
```

### C. Canonical Threat & Risk Data Types
```typescript
export type RiskLevel = "low" | "medium" | "high" | "critical";

export type IndicatorSeverity = "low" | "medium" | "high" | "critical";

export interface ScanIndicator {
  indicator_type: string;
  description: string;
  severity: IndicatorSeverity;
  evidence?: Record<string, unknown>;
}

export interface UnifiedScanResult {
  id: string;
  user_id: string;
  scan_type: "url" | "text" | "email" | "payment" | "ocr";
  submitted_target: string; // Minimized / redacted
  risk_score: number; // Integer 0 to 100
  risk_level: RiskLevel;
  detection_method: "rules" | "ai" | "hybrid";
  indicators: ScanIndicator[];
  explanation: string;
  recommended_actions: string[];
  model_version?: string;
  scanned_at: string;
}
```

---

## 3. Detailed Endpoint Contracts

### 3.1 OAuth Initiation: `POST /functions/v1/start-email-oauth`
Initiates a secure OAuth 2.0 PKCE transaction for mailbox integration.

- **Caller:** Dashboard / Extension (Authenticated User)
- **Request Headers:**
  - `Authorization: Bearer <SUPABASE_JWT>`
  - `Content-Type: application/json`
- **Request Payload:**
```typescript
export interface StartEmailOAuthRequest {
  provider: "gmail" | "outlook";
  redirectUri: string; // Origin-validated redirect endpoint
}
```
- **Response Payload (`200 OK`):**
```typescript
export interface StartEmailOAuthResponse {
  authUrl: string; // Complete provider authorization URL
  state: string; // Cryptographically random, single-use state token
  codeVerifier: string; // Ephemeral PKCE verifier for client session
  expiresAt: string; // ISO 8601 (10-minute expiry)
}
```
- **Error Responses:**
  - `400 Bad Request`: `INVALID_INPUT` (Unsupported provider or invalid redirect URI).
  - `401 Unauthorized`: `UNAUTHORIZED` (Missing or invalid user JWT).
  - `503 Service Unavailable`: `PROVIDER_ERROR` (OAuth provider client ID not configured).

---

### 3.2 OAuth Completion & Token Exchange: `POST /functions/v1/complete-email-oauth`
Exchanges the authorization code for refresh/access tokens, tests initial connection, and records the account.

- **Caller:** Dashboard (Authenticated User callback handler)
- **Request Headers:**
  - `Authorization: Bearer <SUPABASE_JWT>`
  - `Content-Type: application/json`
- **Request Payload:**
```typescript
export interface CompleteEmailOAuthRequest {
  provider: "gmail" | "outlook";
  code: string;
  state: string;
  codeVerifier: string;
  redirectUri: string;
}
```
- **Response Payload (`200 OK`):**
```typescript
export interface CompleteEmailOAuthResponse {
  account: {
    id: string;
    user_id: string;
    provider: "gmail" | "outlook";
    email_address: string;
    connection_status: "connected";
    granted_scopes: string[];
    monitoring_enabled: boolean;
    connected_at: string;
  };
  initialScannedCount: number;
}
```
- **Error Responses:**
  - `400 Bad Request`: `INVALID_INPUT` (State mismatch, PKCE verification failed).
  - `401 Unauthorized`: `UNAUTHORIZED` (Invalid user session).
  - `409 Conflict`: `RESOURCE_EXISTS` (Mailbox is already linked to another account).
  - `502 Bad Gateway`: `PROVIDER_ERROR` (Google/Microsoft rejected authorization code).

---

### 3.3 Mailbox Synchronization: `POST /functions/v1/sync-email-account`
Triggers an immediate audit of incoming mailbox messages.

- **Caller:** Dashboard / Automated Scheduler (Authenticated User)
- **Request Headers:**
  - `Authorization: Bearer <SUPABASE_JWT>`
  - `Content-Type: application/json`
- **Request Payload:**
```typescript
export interface SyncEmailAccountRequest {
  accountId: string; // UUID of connected_email_accounts record
  maxMessages?: number; // Default: 20, Max: 50
}
```
- **Backend Internal Call:** Edge Function decrypts refresh token and delegates to internal worker:
  `POST ${MAIL_SERVICE_URL}/internal/audit-mailbox`
  - `Headers: { "X-API-Key": "<INTERNAL_SECRET>" }`
- **Response Payload (`200 OK`):**
```typescript
export interface SyncEmailAccountResponse {
  accountId: string;
  syncedAt: string;
  messagesAudited: number;
  threatsIdentified: number;
  newScanRecords: UnifiedScanResult[];
}
```
- **Error Responses:**
  - `401 Unauthorized`: `UNAUTHORIZED` (User does not own this mailbox).
  - `404 Not Found`: `RESOURCE_NOT_FOUND` (Account ID does not exist).
  - `410 Gone`: `TOKEN_REVOKED` (Provider reported invalid_grant; user must re-authenticate).
  - `504 Gateway Timeout`: `PROVIDER_ERROR` (Upstream provider timed out).

---

### 3.4 Disconnect Mailbox: `POST /functions/v1/disconnect-email-account`
Revokes credentials with the upstream provider and deletes stored tokens.

- **Caller:** Dashboard (Authenticated User)
- **Request Headers:**
  - `Authorization: Bearer <SUPABASE_JWT>`
  - `Content-Type: application/json`
- **Request Payload:**
```typescript
export interface DisconnectEmailAccountRequest {
  accountId: string;
}
```
- **Response Payload (`200 OK`):**
```typescript
export interface DisconnectEmailAccountResponse {
  accountId: string;
  revokedAt: string;
  tokensPurged: boolean;
}
```
- **Behavioral Guarantee:**
  1. Revokes refresh token at `https://oauth2.googleapis.com/revoke` or Microsoft Graph revoke endpoint.
  2. Permanently deletes record in `public.connected_mailbox_tokens`.
  3. Updates status in `public.connected_email_accounts` to `revoked`.
  4. Dispatches invalidation command to internal mail worker if any cached sessions exist.

---

### 3.5 Universal Scam Analysis: `POST /functions/v1/analyze-scam`
Evaluates untrusted URLs, text, messages, or emails using hybrid rules + AI.

- **Caller:** Extension / Dashboard (Authenticated or Anonymous with Rate Limit)
- **Request Headers:**
  - `Authorization: Bearer <SUPABASE_JWT>` (Optional for anon extension scans)
  - `Content-Type: application/json`
- **Request Payload:**
```typescript
export interface AnalyzeScamRequest {
  scan_type: "url" | "text" | "email" | "message" | "ocr";
  content: string; // The untrusted string to evaluate (max 10,000 chars)
  allow_ai?: boolean; // Default: true
}
```
- **Response Payload (`200 OK`):**
```typescript
export interface AnalyzeScamResponse {
  scan_id?: string; // UUID if user is authenticated and history saved
  risk_score: number; // 0 to 100
  risk_level: RiskLevel;
  detection_method: "rules" | "ai" | "hybrid";
  normalized_target?: string;
  indicators: ScanIndicator[];
  explanation: string;
  recommended_actions: string[];
  model_version?: string;
  evaluated_at: string;
}
```

---

## 4. Observability & Security Audit Logging

### Standardized Security Audit Log Schema
All security-relevant actions (OAuth connections, token updates, credential revocations, and critical scam flags) must produce structured audit logs in PostgreSQL:

```sql
CREATE TABLE IF NOT EXISTS public.security_audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'OAUTH_INITIATED', 'OAUTH_CONNECTED', 'OAUTH_REVOKED', 
        'TOKEN_REFRESHED', 'MAILBOX_SYNCED', 'CRITICAL_SCAM_FLAGGED', 
        'AUTH_FAILURE'
    )),
    ip_hash TEXT NOT NULL,
    user_agent TEXT,
    event_details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);
```

### Logging Rules
1. **Zero Secret Exposure:** Never log authorization codes, refresh tokens, access tokens, or unhashed passwords.
2. **Subject & Body Privacy:** When logging scanned emails, only record SHA-256 fingerprint (`normalized_message_fingerprint`) and truncated/redacted subject lines (max 60 characters).
3. **Correlation Tracking:** Every request passing through Edge Functions assigns an `X-Request-Id` UUID, echoed in all worker calls and response headers.
