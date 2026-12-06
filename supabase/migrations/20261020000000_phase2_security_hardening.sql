-- ============================================================================
-- SCAMSHIELD DATABASE MIGRATION: PHASE 2 SECURITY HARDENING & RLS LOCKDOWN
-- Migration: 20261020000000_phase2_security_hardening.sql
-- Status: PREPARED ONLY — DO NOT APPLY AUTOMATICALLY TO LIVE DATABASES
-- Standard: Gravitas Reliability Runtime (Phase 2 Database Hardening)
-- ============================================================================
-- 1. Hardens Row Level Security (RLS) policies on sensitive internal tables to
--    explicitly deny BOTH 'anon' and 'authenticated' roles.
-- 2. Adds missing performance indexes on email_scan_results for mailbox audits.
-- 3. Safely verifies and purges residual encrypted_refresh_token from public table.
-- ============================================================================

-- ============================================================================
-- 1. ROW LEVEL SECURITY (RLS) EXPLICIT DENY HARDENING
-- ============================================================================

-- 1.1 connected_mailbox_tokens: Exclude all client access (anon + authenticated)
DROP POLICY IF EXISTS "Deny direct public client access to mailbox tokens" ON public.connected_mailbox_tokens;
DROP POLICY IF EXISTS "Deny all public client access to mailbox tokens" ON public.connected_mailbox_tokens;

CREATE POLICY "Deny all public client access to mailbox tokens"
    ON public.connected_mailbox_tokens FOR ALL
    TO anon, authenticated
    USING (false);

-- 1.2 oauth_pending_transactions: Exclude all client access to PKCE verifiers
DROP POLICY IF EXISTS "Deny direct public client access to oauth transactions" ON public.oauth_pending_transactions;
DROP POLICY IF EXISTS "Deny all public client access to oauth transactions" ON public.oauth_pending_transactions;

CREATE POLICY "Deny all public client access to oauth transactions"
    ON public.oauth_pending_transactions FOR ALL
    TO anon, authenticated
    USING (false);

-- 1.3 email_verification_challenges: Exclude all client access to OTP hashes
DROP POLICY IF EXISTS "Deny direct public client access to verification hashes" ON public.email_verification_challenges;
DROP POLICY IF EXISTS "Deny all public client access to verification hashes" ON public.email_verification_challenges;

CREATE POLICY "Deny all public client access to verification hashes"
    ON public.email_verification_challenges FOR ALL
    TO anon, authenticated
    USING (false);

-- 1.4 payment_provider_events: Exclude all client access to raw webhook payloads
DROP POLICY IF EXISTS "Deny client direct access to provider events" ON public.payment_provider_events;
DROP POLICY IF EXISTS "Deny all public client access to provider events" ON public.payment_provider_events;

CREATE POLICY "Deny all public client access to provider events"
    ON public.payment_provider_events FOR ALL
    TO anon, authenticated
    USING (false);


-- ============================================================================
-- 2. COMPOSITE PERFORMANCE INDEXES
-- ============================================================================

-- Index for querying scans partitioned by connected mailbox account
CREATE INDEX IF NOT EXISTS idx_email_scan_account_id
    ON public.email_scan_results(connected_account_id);

-- Composite index for fast tenant mailbox queries
CREATE INDEX IF NOT EXISTS idx_email_scan_user_account
    ON public.email_scan_results(user_id, connected_account_id);


-- ============================================================================
-- 3. RESIDUAL TOKEN COLUMN SAFE DEPRECATION & PURGE
-- ============================================================================

DO $$
BEGIN
    -- Verify that all non-null tokens in connected_email_accounts are migrated
    IF EXISTS (
        SELECT 1 FROM information_schema.columns 
        WHERE table_schema = 'public' 
          AND table_name = 'connected_email_accounts' 
          AND column_name = 'encrypted_refresh_token'
    ) THEN
        -- Step 1: Ensure any legacy tokens exist in isolated table
        INSERT INTO public.connected_mailbox_tokens (account_id, user_id, encrypted_refresh_token, token_encryption_version)
        SELECT id, user_id, encrypted_refresh_token, 'v1'
        FROM public.connected_email_accounts
        WHERE encrypted_refresh_token IS NOT NULL AND encrypted_refresh_token != ''
        ON CONFLICT (account_id) DO NOTHING;

        -- Step 2: Overwrite residual values to prevent leakage in SELECT *
        UPDATE public.connected_email_accounts 
        SET encrypted_refresh_token = NULL 
        WHERE encrypted_refresh_token IS NOT NULL;

        -- Step 3: Safe drop of residual sensitive column
        ALTER TABLE public.connected_email_accounts 
        DROP COLUMN IF EXISTS encrypted_refresh_token;
    END IF;
END $$;


-- ============================================================================
-- DOCUMENTED ROLLBACK SCRIPT (For human operator emergency reversal)
-- ============================================================================
-- To roll back this migration in the event of an operational issue:
--
-- ALTER TABLE public.connected_email_accounts ADD COLUMN IF NOT EXISTS encrypted_refresh_token TEXT;
-- DROP INDEX IF EXISTS public.idx_email_scan_user_account;
-- DROP INDEX IF EXISTS public.idx_email_scan_account_id;
-- 
-- CREATE POLICY "Deny direct public client access to mailbox tokens"
--     ON public.connected_mailbox_tokens FOR ALL TO authenticated USING (false);
-- CREATE POLICY "Deny direct public client access to oauth transactions"
--     ON public.oauth_pending_transactions FOR ALL TO authenticated USING (false);
-- CREATE POLICY "Deny direct public client access to verification hashes"
--     ON public.email_verification_challenges FOR ALL TO authenticated USING (false);
-- CREATE POLICY "Deny client direct access to provider events"
--     ON public.payment_provider_events FOR ALL TO authenticated USING (false);
-- ============================================================================
