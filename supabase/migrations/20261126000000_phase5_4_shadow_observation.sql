-- ScamShield Phase 5.4 — Controlled Shadow Observation & Human Review Schema
-- Strictly isolated from active scan_history, blocking decisions, and user verdicts.

CREATE TABLE IF NOT EXISTS public.shadow_observations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    observation_id TEXT NOT NULL UNIQUE,
    inspection_id TEXT NOT NULL,
    user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    schema_version TEXT NOT NULL DEFAULT 'shadow-obs-v1.0.0',
    privacy_safe_url TEXT NOT NULL,
    registrable_domain TEXT NOT NULL,
    production_verdict TEXT NOT NULL,
    production_score INTEGER NOT NULL CHECK (production_score >= 0 AND production_score <= 100),
    deterministic_rule_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    reputation_output JSONB NOT NULL DEFAULT '{}'::jsonb,
    url_model_output JSONB NOT NULL DEFAULT '{"status":"unavailable"}'::jsonb,
    website_v1_1_output JSONB NOT NULL DEFAULT '{"status":"unavailable"}'::jsonb,
    website_v1_2_output JSONB NOT NULL DEFAULT '{"status":"unavailable"}'::jsonb,
    disagreement_category TEXT NOT NULL DEFAULT 'agreement' CHECK (
        disagreement_category IN (
            'agreement',
            'potential_false_positive',
            'potential_false_negative',
            'model_uncertainty',
            'missing_evidence',
            'inspection_failure',
            'label_uncertainty',
            'requires_manual_review'
        )
    ),
    inspection_completeness TEXT NOT NULL CHECK (inspection_completeness IN ('complete', 'partial', 'failed')),
    page_extraction_status TEXT NOT NULL,
    html_dom_extraction_status TEXT NOT NULL,
    redirect_count INTEGER NOT NULL DEFAULT 0 CHECK (redirect_count >= 0),
    model_latency_ms NUMERIC(10, 3) NOT NULL DEFAULT 0,
    inspection_latency_ms NUMERIC(10, 3) NOT NULL DEFAULT 0,
    evidence_provenance JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_info TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (timezone('utc', now()) + interval '90 days')
);

CREATE INDEX IF NOT EXISTS idx_shadow_obs_domain ON public.shadow_observations(registrable_domain);
CREATE INDEX IF NOT EXISTS idx_shadow_obs_created ON public.shadow_observations(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shadow_obs_disagreement ON public.shadow_observations(disagreement_category);

ALTER TABLE public.shadow_observations ENABLE ROW LEVEL SECURITY;

-- Users may read only their own shadow observations; writes are restricted to service_role
CREATE POLICY "Users read own shadow observations"
    ON public.shadow_observations
    FOR SELECT
    TO authenticated
    USING (auth.uid() = user_id);

CREATE TABLE IF NOT EXISTS public.shadow_review_labels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    observation_id TEXT NOT NULL REFERENCES public.shadow_observations(observation_id) ON DELETE CASCADE,
    reviewer_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    review_status TEXT NOT NULL CHECK (
        review_status IN (
            'confirmed_legitimate',
            'confirmed_malicious',
            'suspicious_unconfirmed',
            'inconclusive',
            'insufficient_evidence',
            'duplicate_case'
        )
    ),
    evidence_notes TEXT NOT NULL,
    review_provenance TEXT NOT NULL DEFAULT 'analyst_manual_review',
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT unique_shadow_observation_reviewer UNIQUE (observation_id, reviewer_id)
);

CREATE INDEX IF NOT EXISTS idx_shadow_review_obs ON public.shadow_review_labels(observation_id);
CREATE INDEX IF NOT EXISTS idx_shadow_review_status ON public.shadow_review_labels(review_status);

ALTER TABLE public.shadow_review_labels ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Reviewers read own shadow reviews"
    ON public.shadow_review_labels
    FOR SELECT
    TO authenticated
    USING (auth.uid() = reviewer_id);

CREATE POLICY "Reviewers insert own shadow reviews"
    ON public.shadow_review_labels
    FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = reviewer_id AND length(trim(evidence_notes)) >= 10);

CREATE POLICY "Reviewers update own shadow reviews"
    ON public.shadow_review_labels
    FOR UPDATE
    TO authenticated
    USING (auth.uid() = reviewer_id)
    WITH CHECK (auth.uid() = reviewer_id AND length(trim(evidence_notes)) >= 10);
