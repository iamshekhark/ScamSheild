# ScamShield — File-by-File Implementation Plan (Phase 2+)

**Plan Date:** November 22, 2026  
**Auditor:** Antigravity / Senior Application Security & Systems Engineer  
**Standard:** Gravitas Safe Execution Runtime  
**Status:** PROPOSED & PENDING HUMAN APPROVAL (No source files modified during audit)  

---

## 1. Overview & Phased Roadmap

This execution roadmap provides an actionable, file-by-file specification of all remediation tasks required to resolve the security vulnerabilities, architectural disconnects, and functional bugs identified in Phase 0 and Phase 1.

### Planned Phases
- **Phase 2 — Security & Cryptographic Hardening:** Fix CORS bypass, eliminate insecure fallbacks, normalize environment variables, and apply database cleanups.
- **Phase 3 — Unified Backend & Worker Architecture:** Transition `mail-service` to a stateless worker, implement the real `sync-email-account` proxy, and eliminate the client-side mock hijack.
- **Phase 4 — Real Gmail & Outlook Integration:** Test and verify end-to-end OAuth flow, header auditing, token revocation, and real test suite assertions.
- **Phase 5 — AI & Scam Detection Reliability:** Refactor Gemini AI prompt, prevent rule dilution, and harden against prompt injection.

---

## 2. File-by-File Change Plan

| Target File | Current Problem / Vulnerability | Proposed Concrete Changes | Phase | Dependencies | Risk |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `mail-service/src/server.js` | 1. CORS matches any `.vercel.app` or `.onrender.com`.<br/>2. `requireApiKey` bypassed on CORS match.<br/>3. Writes tokens to `.token_cache.json` on disk.<br/>4. Falls back to `MAIL_SERVICE_API_KEY` for crypto. | 1. Replace dynamic regex with strict array of allowed production origins.<br/>2. Require valid API key or Supabase JWT on all endpoints.<br/>3. Delete file cache logic; make worker stateless.<br/>4. Require explicit `TOKEN_ENCRYPTION_KEY`. | Phase 2 & 3 | `TOKEN_ENCRYPTION_KEY` | **High** |
| `supabase/functions/_shared/crypto.ts` | Falls back to `SUPABASE_SERVICE_ROLE_KEY` or default hardcoded string if `TOKEN_ENCRYPTION_KEY` is missing. | Require valid 32-byte `TOKEN_ENCRYPTION_KEY`. Throw startup exception if absent. Remove hardcoded fallback strings. | Phase 2 | Supabase secrets | Medium |
| `supabase/functions/sync-email-account/index.ts` | **Fake Stub:** Updates timestamp and queries database count. Never connects to Gmail or Microsoft Graph. | 1. Verify user ownership via JWT.<br/>2. Retrieve and decrypt refresh token from `connected_mailbox_tokens`.<br/>3. Call stateless mail-service worker with token.<br/>4. Insert audited results into `email_scan_results`. | Phase 3 | `connected_mailbox_tokens`, `mail-service` | **High** |
| `supabase/functions/disconnect-email-account/index.ts` | Deletes DB rows but does not revoke refresh token with Google/Microsoft, leaving credentials active. | 1. Query token from `connected_mailbox_tokens`.<br/>2. Send revoke HTTP call to Google/Microsoft revoke endpoint.<br/>3. Delete row in `connected_mailbox_tokens`.<br/>4. Set status in `connected_email_accounts` to `revoked`. | Phase 3 | Provider revoke APIs | Medium |
| `supabase/functions/analyze-scam/index.ts` | 1. Rule score diluted by AI score averaging.<br/>2. Gemini output unconstrained by schema.<br/>3. Susceptible to prompt injection.<br/>4. Key naming fallback mismatch. | 1. Enforce rule floor score (`Math.max(ruleScore, blended)`).<br/>2. Add `response_mime_type: "application/json"`.<br/>3. Wrap untrusted input in strict boundary XML tags.<br/>4. Normalize key check to `GEMINI_API_KEY`. | Phase 5 | Google AI Studio | Medium |
| `dashboard/src/lib/supabase.ts` | `LocalMockClient` intercepts production OAuth and sync calls, writing to `localStorage` and masking failures. | 1. Remove mock hijack on production function invokes.<br/>2. Provide non-deceptive diagnostic banner when live Supabase credentials are unset.<br/>3. Ensure all live calls route to Edge Functions. | Phase 3 | Supabase project URL & keys | Medium |
| `dashboard/src/components/EmailConnections.tsx` | Relies on inconsistent response payload formats between mock and live functions. | Align completely with Unified API Contract (`StartEmailOAuthResponse`, `CompleteEmailOAuthResponse`, `SyncEmailAccountResponse`). | Phase 3 & 4 | `dashboard/src/lib/supabase.ts` | Low |
| `supabase/migrations/20261020000000_cleanup_and_indexes.sql` *(New File)* | Residual `encrypted_refresh_token` column on `connected_email_accounts`; missing index on `email_scan_results(connected_account_id)`. | 1. `ALTER TABLE connected_email_accounts DROP COLUMN IF EXISTS encrypted_refresh_token;`<br/>2. `CREATE INDEX IF NOT EXISTS idx_email_scan_account_id ON email_scan_results(connected_account_id);` | Phase 2 | Existing migrations | Low |
| `.gitignore` | Root `.gitignore` does not explicitly ignore `.token_cache.json`. | Add `.token_cache.json` and `*.token_cache` to root `.gitignore`. | Phase 2 | None | Low |
| `tests/edge_functions_contract.test.js` | Uses internal simulator functions rather than testing real Edge Functions. | Refactor contract tests to invoke actual Deno Edge Function endpoints or standardized test harness. | Phase 4 | Local test harness | Medium |
| `tests/phase4_email_integrations.test.js` | Tests internal mock token objects in memory; does not test real end-to-end sync or revocation. | Update test scenarios to validate token exchange, stateless worker processing, and revocation flow. | Phase 4 | Refactored mail-service | Medium |

---

## 3. Rollout & Rollback Strategy

### Pre-Deployment Checkpoint
- Verify that `TOKEN_ENCRYPTION_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `MICROSOFT_CLIENT_ID`, and `MICROSOFT_CLIENT_SECRET` are configured identically across Supabase project secrets and Render environment variables.

### Rollback Strategy
- All database changes are purely additive (dropping deprecated nullable column, adding indexes).
- Source changes can be cleanly rolled back via Git commits per phase without database schema rollback complications.
