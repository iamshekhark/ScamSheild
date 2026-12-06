# ScamShield — Supabase Migration Audit (`twrdubnndhgbqlaeeabl`)

*Note: Hosted migration history (`supabase migration list`) cannot be queried in this offline sandbox without `BypassSandbox: true` and auth.*

| Migration File | Tables / Objects Affected | Type | RLS & Security | Dependencies | Status |
|---|---|---|---|---|---|
| `20261019000000_payment_scam_verification.sql` | `payment_scan_results`, `payment_evidence`, `payment_provider_events` + indexes | Additive (`CREATE TABLE IF NOT EXISTS`) | RLS enabled; user-scoped | `auth.users(id)` | `NEEDS_MANUAL_VERIFICATION` |
| `20261020000000_phase2_security_hardening.sql` | Security hardening constraints/policies | Additive / Hardening | Strengthens RLS/ownership | Earlier tables | `NEEDS_MANUAL_VERIFICATION` |
| `20261021000000_phase3_mailbox_sync_cursor.sql` | Email account sync cursor columns/indexes | Additive | Preserves user-scoped RLS | `email_integration_alerts` | `NEEDS_MANUAL_VERIFICATION` |
| `20261125000000_email_batch_scanning.sql` | Email batch scan tables/columns | Additive | User-scoped RLS | `email_integration_alerts` | `NEEDS_MANUAL_VERIFICATION` |
| `20261126000000_phase5_4_shadow_observation.sql` | `shadow_observations` (90-day TTL), `shadow_review_labels` | Additive (`CREATE TABLE IF NOT EXISTS`) | RLS enabled; `shadow_observations` read-only for `authenticated` (`auth.uid() = user_id`), writes `service_role` only; `shadow_review_labels` reviewer-scoped | `auth.users(id)` | **`DEPLOY_REQUIRED`** (verify first) |
| `20261127000000_phase7_1_shadow_ai_reviews.sql` | `shadow_ai_reviews` | Additive (`CREATE TABLE IF NOT EXISTS`) | RLS enabled (`auth.uid() = user_id`); isolated from `shadow_review_labels` | `20261126000000` (`shadow_observations`) | **`DEPLOY_REQUIRED`** (verify first) |
| `20261202000000_phase8_extension_sync.sql` | `extension_devices`, `extension_pairing_codes`, `website_visit_events`, `user_privacy_settings` | Additive (`CREATE TABLE IF NOT EXISTS`) | RLS enabled (`auth.uid() = user_id`); **`REVOKE SELECT (token_hash)`** from `authenticated, anon` | `auth.users(id)` | **`DEPLOY_REQUIRED`** (verify first) |
