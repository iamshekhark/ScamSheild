# Phase 8.5 — Sync Reliability Report

## Offline & Retry Architecture
- **Persistent Queue**: `ScamStorage.enqueueVisitEvent()` stores unsent events in `chrome.storage.local` (`pending_visit_queue`, capped at 250 items, deduplicated by `event_id`).
- **Alarm-Based Flush**: `extension/manifest.json` includes `"alarms"`, and `background.js` registers `"scamshield-sync-flush"` (`periodInMinutes: 1`) to drain queued events after MV3 worker restarts or offline periods.
- **Bounded Backoff**: `ScamApi.fetchWithRetry()` handles transient 429/5xx/network errors with 8s `AbortController` timeouts, and `flushPendingVisitQueue()` applies exponential backoff via `ScamStorage.markQueueBackoff()` up to 6 retries.
- **Idempotent Ingestion**: `extension-sync` upserts events on `(user_id, event_id)` with `ignoreDuplicates: true`, preventing duplicate rows across retries.
- **Paused vs Revoked Differentiation**: If user disables sync in dashboard privacy settings, `ingest_events` returns HTTP 200 `{ ok: true, inserted: 0, sync_paused: true }` without invalidating the device token; if the device is revoked, it returns HTTP 401 and the extension clears `device_token`.
