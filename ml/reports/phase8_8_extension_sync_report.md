# Phase 8.8 — Extension to Website Activity Sync Report

## End-to-End Trace (Steps 1–14)
1. **User logs into website (`App.tsx`)**: Authenticated via Supabase Auth.
2. **User initiates pairing (`ExtensionConnect.tsx`)**: Calls `supabase.functions.invoke("extension-sync", { body: { action: "get_sync_overview" } })` and `create_pairing_code`.
   - **Failing Step Identified**: `extension-sync` returned `404` on live Supabase (`twrdubnndhgbqlaeeabl`) because it has not been deployed remotely yet, and `website_visit_events` / `extension_devices` / `extension_pairing_codes` / `user_privacy_settings` tables are in a local-only migration (`20261202000000_phase8_extension_sync.sql`).
3. **Frontend error handling gap**: `ExtensionConnect.tsx` and `WebsiteActivity.tsx` surfaced raw `FunctionsFetchError` (`Failed to send a request to the Edge Function`) without distinguishing `FUNCTION_NOT_DEPLOYED` vs `AUTH_REQUIRED` vs `NETWORK_UNAVAILABLE`, and without a Retry button on `ExtensionConnect.tsx`.
4. **Extension local flow (Steps 4–10)**:
   - `popup.js` -> `background.js` (`EXCHANGE_PAIRING_CODE`) -> `ScamApi.pairExtension` -> `ScamStorage.setSyncConfig`.
   - `tabs.onUpdated` -> `runAutomaticScan` -> `enqueueVisitIfEnabled` -> `ScamStorage.enqueueVisitEvent` -> `flushPendingVisitQueue` -> `ScamApi.syncVisitEvents`.
   - Verified locally in `tests/phase8_e2e_sync.test.js` (including incognito exclusion, offline buffering, MV3 restart recovery, duplicate `event_id` idempotency, and `401` device revocation).

## Fixes Planned
- Add structured error classification + retry UX in `ExtensionConnect.tsx` and `WebsiteActivity.tsx` via `invokeEdgeFunction`.
- Ensure `extension-sync` Edge Function handles all structured error codes (`AUTH_REQUIRED`, `INVALID_REQUEST`, `EXTENSION_NOT_PAIRED`, `EXTENSION_REVOKED`, `SYNC_DISABLED`, `DATABASE_ERROR`) cleanly.
- Expand `tests/phase8_e2e_sync.test.js` to cover multiple tabs, multiple connected devices, expired session, and disabled synchronization.
