# Phase 8.3 — Extension Reliability Audit

## Scope
Audited the Chrome MV3 extension runtime in `extension/manifest.json`, `extension/storage.js`, `extension/api.js`, and `extension/background.js`.

## Findings & Remediations
1. **Tab state memory/storage growth**: Previously `tab_scan_<tabId>` keys accumulated across closed tabs. Added `ScamStorage.cleanupTabScan(tabId)` invoked on `chrome.tabs.onRemoved` along with `lastNotifiedTabKey.delete(tabId)`.
2. **MV3 service worker suspension & offline resilience**: Previously no persistent visit sync queue or periodic wakeup existed. Added `pending_visit_queue` in `chrome.storage.local` (bounded at 250 entries, idempotent by `event_id`) and a 1-minute `chrome.alarms` schedule (`"scamshield-sync-flush"` + `"alarms"` permission in `manifest.json`).
3. **Network failure & retry behavior**: Added `ScamApi.fetchWithRetry()` with `AbortController` 8s timeout, bounded exponential backoff on 429/5xx/network errors, and immediate fail-fast on 4xx client/auth errors.
4. **Revocation handling**: `flushPendingVisitQueue()` detects HTTP 401/403 from `/extension-sync`, clears `device_token`, sets `sync_enabled: false`, and surfaces a re-pair status message without retrying indefinitely.
