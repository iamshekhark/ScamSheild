# Phase 8 — History Sync Report

## End-to-End Sync Design
- **Opt-In Model**: Disabled by default in both extension (`sync_enabled: false`) and database (`website_history_sync_enabled = FALSE`).
- **Pairing**: Dashboard generates a 10-minute single-use code (`create_pairing_code`, max 5 per 10 min); extension exchanges it (`exchange_pairing_code`) for a scoped `ss_dev_*` device token.
- **Ingestion**: `background.js` enqueues non-incognito top-level visits with `event_id`, `domain`, optional sanitized `origin + pathname` (only when `full_url_sync` is enabled), `risk_score`, `risk_category`, `detection_reasons`, and `scan_status`.
- **Idempotency**: `website_visit_events` enforces `UNIQUE (user_id, event_id)`, and `extension-sync` upserts with `ignoreDuplicates: true`.
- **Lifecycle Controls**: Pause/resume on extension, enable/disable/retention/delete-all/delete-domain/export on dashboard, and instant device revocation.
