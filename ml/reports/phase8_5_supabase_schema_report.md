# Phase 8.5 — Supabase Schema Report

## Migration File
- `supabase/migrations/20261202000000_phase8_extension_sync.sql` (local migration created; **not** applied to production DB).

## Tables & Indexes
1. `public.extension_devices`: `id`, `user_id`, `device_name`, `token_hash` (UNIQUE, `SELECT (token_hash)` revoked from `authenticated, anon`), `token_prefix`, `status` (`active` | `revoked`), `last_seen_at`, `revoked_at`, `created_at`.
2. `public.extension_pairing_codes`: `id`, `user_id`, `code_hash` (UNIQUE), `expires_at`, `used_at`, `created_at`.
3. `public.website_visit_events`: `id`, `user_id`, `device_id`, `event_id`, `domain`, `normalized_url`, `page_title`, `visited_at`, `risk_score` (0–100 or NULL), `risk_category`, `detection_reasons` (JSONB), `scan_status` (`completed` | `incomplete` | `failed` | `unavailable` | `not_yet_scanned`), `engine_version`. Unique index `uq_website_visit_events_user_event` on `(user_id, event_id)` ensures idempotency.
4. `public.user_privacy_settings`: `user_id` (PK), `website_history_sync_enabled` (default `false`), `full_url_sync_enabled` (default `false`), `retention_days` (default `30`, check `IN (7, 30, 90, 365)`).

## Row-Level Security
All 4 tables enable RLS (`auth.uid() = user_id`) so users can only read/manage their own devices, pairing codes, visit events, and privacy settings.
