-- ============================================================================
-- SCAMSHIELD DATABASE MIGRATION: PHASE 3 MAILBOX SYNC CURSOR & PERFORMANCE INDEXES
-- Migration: 20261021000000_phase3_mailbox_sync_cursor.sql
-- Status: PREPARED (UNAPPLIED - to be applied by DB administrator in staging/production)
-- ============================================================================
-- Description:
-- Adds `last_sync_cursor` to `public.connected_email_accounts` to support stateless,
-- incremental mailbox synchronization across Gmail (historyId) and Microsoft Graph
-- (delta tokens / @odata.deltaLink).
--
-- Adds performance indexes on `connection_status` and `last_successful_sync_at` for
-- high-throughput worker audit scheduling.
--
-- ROLLBACK INSTRUCTIONS:
-- To rollback this migration, execute:
--   DROP INDEX IF EXISTS public.idx_connected_email_status;
--   DROP INDEX IF EXISTS public.idx_connected_email_last_sync;
--   ALTER TABLE public.connected_email_accounts DROP COLUMN IF EXISTS last_sync_cursor;
-- ============================================================================

-- 1. ADD INCREMENTAL SYNC CURSOR COLUMN
-- Stores provider-specific incremental synchronization state:
-- - Gmail: string representation of uint64 historyId (e.g. "10549210")
-- - Microsoft Graph: opaque deltaLink or deltaToken URL string
ALTER TABLE public.connected_email_accounts
    ADD COLUMN IF NOT EXISTS last_sync_cursor TEXT;

COMMENT ON COLUMN public.connected_email_accounts.last_sync_cursor IS
    'Opaque synchronization cursor from provider: historyId for Gmail, @odata.deltaLink/deltaToken for Microsoft Graph.';

-- 2. PERFORMANCE INDEXES FOR WORKER & AUDIT QUERIES
-- Optimizes background sync workers querying active connections
CREATE INDEX IF NOT EXISTS idx_connected_email_status
    ON public.connected_email_accounts(connection_status);

-- Optimizes cursor age inspection and rate-limiting sweeps
CREATE INDEX IF NOT EXISTS idx_connected_email_last_sync
    ON public.connected_email_accounts(last_successful_sync_at DESC NULLS LAST);

-- 3. AUDIT VERIFICATION QUERY (For DBA verification after apply)
-- SELECT column_name, data_type, is_nullable
-- FROM information_schema.columns
-- WHERE table_name = 'connected_email_accounts' AND column_name = 'last_sync_cursor';
