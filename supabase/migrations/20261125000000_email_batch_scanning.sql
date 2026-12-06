-- ============================================================================
-- SCAMSHIELD DATABASE MIGRATION: EMAIL BATCH SCANNING & PROVIDER ISOLATION
-- Migration: 20261125000000_email_batch_scanning.sql
-- Status: PREPARED (UNAPPLIED - apply via `npx supabase db push --remote` after approval)
-- ============================================================================

-- 1. EMAIL SCAN BATCHES TABLE
CREATE TABLE IF NOT EXISTS public.email_scan_batches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    connected_account_id UUID NOT NULL REFERENCES public.connected_email_accounts(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('gmail', 'outlook')),
    mailbox_email TEXT NOT NULL,
    batch_number INTEGER NOT NULL DEFAULT 1,
    batch_size INTEGER NOT NULL DEFAULT 10 CHECK (batch_size >= 1 AND batch_size <= 50),
    total_messages INTEGER NOT NULL DEFAULT 0,
    processed_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    threats_detected INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'completed', 'completed_with_errors', 'failed')),
    error_summary TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_email_scan_batches_user_id ON public.email_scan_batches(user_id);
CREATE INDEX IF NOT EXISTS idx_email_scan_batches_account_id ON public.email_scan_batches(user_id, connected_account_id, created_at DESC);

ALTER TABLE public.email_scan_batches ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Users can manage own email scan batches" ON public.email_scan_batches;
CREATE POLICY "Users can manage own email scan batches"
    ON public.email_scan_batches FOR ALL
    USING (auth.uid() = user_id)
    WITH CHECK (auth.uid() = user_id);

-- 2. LINK EMAIL SCAN RESULTS TO BATCHES & TRACK PER-MESSAGE SCAN STATUS
ALTER TABLE public.email_scan_results
    ADD COLUMN IF NOT EXISTS batch_id UUID REFERENCES public.email_scan_batches(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS scan_status TEXT NOT NULL DEFAULT 'completed' CHECK (scan_status IN ('pending', 'completed', 'failed')),
    ADD COLUMN IF NOT EXISTS scan_error TEXT;

CREATE INDEX IF NOT EXISTS idx_email_scan_batch_id ON public.email_scan_results(batch_id);
