# Phase 8 — Privacy & Security Report

## Security & Privacy Controls
1. **Incognito Exclusion**: `tab.incognito === true` bypasses local scan history and remote visit sync queues.
2. **Data Minimization**: Never collects passwords, form fields, cookies, tokens, UPI PINs, OTPs, raw HTML, or screenshots. Query strings, URL fragments, and credentials are stripped before enqueueing and re-sanitized in `extension-sync`.
3. **Token Hashing & Column Protection**: Pairing codes and `ss_dev_*` tokens are stored only as SHA-256 hashes; `REVOKE SELECT (token_hash) ON public.extension_devices FROM authenticated, anon` blocks client reads.
4. **Row-Level Security**: `extension_devices`, `extension_pairing_codes`, `website_visit_events`, and `user_privacy_settings` enforce `auth.uid() = user_id`.
5. **CORS & Input Validation**: `cors.ts` permits `x-extension-device-token` only for allowed origins and `chrome-extension://`; `extension-sync` validates `scan_status`, `retention_days`, and `risk_score` bounds.
