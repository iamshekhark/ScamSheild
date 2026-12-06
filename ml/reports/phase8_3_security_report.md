# Phase 8.3 — Extension Security & Privacy Report

## Controls Verified
1. **Incognito exclusion**: `tabs.onUpdated` and `AUTO_INSPECT_DOM` pass `tab.incognito` to `runAutomaticScan()`. When `incognito === true`, neither `ScamStorage.addLocalScan()` nor `enqueueVisitIfEnabled()` is executed.
2. **Opt-in default**: `ScamStorage.getSyncConfig()` defaults to `sync_enabled: false` and `full_url_sync: false`.
3. **Data minimization & credential stripping**: `buildVisitEventPayload()` extracts only `domain` by default (`normalized_url: null`, `page_title: null`). Even when `fullUrlSync: true`, query strings, hash fragments, and embedded URL credentials are stripped (`${parsed.origin}${parsed.pathname}`). No cookies, tokens, form inputs, passwords, UPI PINs, OTPs, or raw HTML are collected.
4. **Scoped device auth**: Sync uses `X-Extension-Device-Token` rather than storing user passwords or long-lived Supabase refresh tokens in the extension. Revoked tokens (HTTP 401/403) automatically wipe local `device_token`.
