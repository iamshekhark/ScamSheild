# Phase 8.5 — Browsing History Privacy Report

## Privacy Guarantees
1. **Strict Opt-In Default**: Both `ScamStorage.getSyncConfig()` (`sync_enabled: false`, `full_url_sync: false`) and `public.user_privacy_settings` (`website_history_sync_enabled = FALSE`, `full_url_sync_enabled = FALSE`, `retention_days = 30`) default to sync disabled.
2. **Incognito Exclusion**: `background.js` passes `tab.incognito` to `runAutomaticScan()` and skips both `ScamStorage.addLocalScan()` and `enqueueVisitIfEnabled()` for incognito tabs.
3. **Zero Sensitive Field Collection**: Never collects passwords, form fields, cookies, auth tokens, UPI PINs, OTPs, raw HTML, or screenshots.
4. **Query/Fragment/Credential Stripping & Server Enforcement**: `buildVisitEventPayload()` strips credentials, query parameters, and URL fragments. Even if `full_url_sync_enabled` is false, `extension-sync` (`ingest_events`) enforces `normalized_url: null` and `page_title: null` server-side based on `user_privacy_settings`.
5. **User Deletion & Export**: Users can delete all synced history (`delete_history`), delete history for a specific domain, adjust retention (`7/30/90/365` days), or export filtered activity as JSON.
