# Phase 8 — Extension Reliability Report

## Hardening Implemented
- **Tab Cleanup**: `chrome.tabs.onRemoved` clears `lastNotifiedTabKey` and removes `tab_scan_<tabId>` via `ScamStorage.cleanupTabScan()`.
- **Persistent Offline Queue**: `pending_visit_queue` in `chrome.storage.local` (max 250 items, deduplicated by `event_id`).
- **Periodic Flush**: `chrome.alarms` (`"scamshield-sync-flush"`, 1-minute interval, `"alarms"` permission in `manifest.json`) drains queued events across MV3 service worker restarts.
- **Network Timeouts & Backoff**: `ScamApi.fetchWithRetry()` enforces an 8s `AbortController` timeout and retries 429/5xx/network failures without retrying 4xx auth/client errors. `flushPendingVisitQueue()` backs off exponentially up to 15 minutes (`markQueueBackoff`) and wipes `device_token` on HTTP 401/403 revocation.

## Verification
- `node --test tests/phase8_3_extension_reliability.test.js`: **5/5 passing**.
