# Phase 8.8 — Edge Function Test Report

## Live OPTIONS Preflight Probe (`twrdubnndhgbqlaeeabl.supabase.co`)
- `inspect-website`: `204` (`ACAO: http://localhost:5173`)
- `start-email-oauth`: `204` (`ACAO: http://localhost:5173`)
- `complete-email-oauth`: `204` (`ACAO: http://localhost:5173`)
- `generate-insights`: `204` (`ACAO: http://localhost:5173`)
- `verify-payment-risk`: `204` (`ACAO: http://localhost:5173`)
- `scan-email`: `204` (`ACAO: http://localhost:5173`)
- `extension-sync`: `404` (not yet deployed to remote Supabase project)

## Local Fixes & Unit/Integration Verification
- Added `invokeEdgeFunction` and `classifyEdgeFunctionError` in `dashboard/src/lib/supabase.ts` supporting structured error codes (`AUTH_REQUIRED`, `INVALID_REQUEST`, `FUNCTION_NOT_DEPLOYED`, `FUNCTION_TIMEOUT`, `CORS_ERROR`, `INVALID_JWT`, `OAUTH_NOT_CONFIGURED`, `OAUTH_REDIRECT_MISMATCH`, `OAUTH_TOKEN_EXCHANGE_FAILED`, `DATABASE_ERROR`, `RLS_ACCESS_DENIED`, `EXTENSION_NOT_PAIRED`, `EXTENSION_REVOKED`, `SYNC_DISABLED`, `NETWORK_UNAVAILABLE`, `INTERNAL_ERROR`).
- Updated `supabase/functions/_shared/cors.ts` to allow `localhost` / `127.0.0.1` preview ports and `x-extension-device-token`.
- Verified with `tests/phase8_8_fixes.test.js` (`6/6` passed).
