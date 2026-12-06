# Phase 8.5 — Security Report

## Threat Model & Mitigations
1. **No Raw Token Storage**: Pairing codes and `ss_dev_*` device tokens are hashed with SHA-256 (`sha256Hex`) before storage in `extension_pairing_codes` and `extension_devices`. `REVOKE SELECT (token_hash) ON public.extension_devices FROM authenticated, anon` prevents token hashes from leaking to client queries.
2. **Single-Use Replay Prevention**: `exchange_pairing_code` atomically updates `used_at` only when `used_at IS NULL AND expires_at > NOW()`, preventing concurrent or repeated code reuse.
3. **Pairing Rate Limiting**: `create_pairing_code` caps generation at 5 codes per 10 minutes per user (HTTP 429 on excess).
4. **CORS Header Hardening**: `supabase/functions/_shared/cors.ts` explicitly allows `x-extension-device-token` while restricting origins to configured localhost/dashboard origins and `chrome-extension://`.
5. **Input Sanitization**: `sanitizeEvent()` validates `event_id` and `domain`, clamps `risk_score` to `[0, 100]`, restricts `scan_status` to the allowed enum, and strips query/fragment strings from `normalized_url`.
