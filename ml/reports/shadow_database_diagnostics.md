# ScamShield — Shadow Database Diagnostics

**Date:** 2026-11-26

---

## 1. Observed Diagnostics

- **Linked Supabase Project:** `twrdubnndhgbqlaeeabl` (`production`).
- **PostgREST Probe (`GET /rest/v1/shadow_observations?select=observation_id&limit=1`):** Returned HTTP **`404`** (`PGRST205: Could not find the table 'public.shadow_observations' in the schema cache`).
- **CLI Check (`npx supabase migration list --remote`):** Failed with `DbConfigLoginRoleMissingPrivilegedRoleError` (`cli_login_postgres` lacks `CREATEROLE` on remote DB).
- **RLS & Environment Separation:** Production `twrdubnndhgbqlaeeabl` remains untouched; staging migration `20261126000000_phase5_4_shadow_observation.sql` (with RLS enabled) is awaiting a dedicated staging Supabase project.
