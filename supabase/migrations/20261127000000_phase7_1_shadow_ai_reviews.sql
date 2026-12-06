-- ScamShield Phase 7.1 — Dedicated Gemini AI Advisory Review History Table
-- Strictly isolated from human-reviewed ground truth (shadow_review_labels) and production verdicts.

CREATE TABLE IF NOT EXISTS public.shadow_ai_reviews (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    observation_id TEXT NOT NULL REFERENCES public.shadow_observations(observation_id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    review_version TEXT NOT NULL DEFAULT 'gemini-shadow-review-v1',
    gemini_model TEXT NOT NULL,
    independent_category TEXT NOT NULL CHECK (
        independent_category IN (
            'LIKELY_LEGITIMATE',
            'LIKELY_PHISHING',
            'LIKELY_SCAM',
            'SUSPICIOUS_UNCERTAIN',
            'INSUFFICIENT_EVIDENCE'
        )
    ),
    comparison_outcome TEXT NOT NULL CHECK (
        comparison_outcome IN (
            'AGREEMENT',
            'POSSIBLE_FALSE_POSITIVE',
            'POSSIBLE_FALSE_NEGATIVE',
            'CATEGORY_DISAGREEMENT',
            'UNCERTAIN',
            'INSUFFICIENT_EVIDENCE'
        )
    ),
    potential_error_type TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (
        potential_error_type IN ('NONE', 'FALSE_POSITIVE', 'FALSE_NEGATIVE', 'UNKNOWN')
    ),
    ai_certainty TEXT NOT NULL CHECK (ai_certainty IN ('LOW', 'MEDIUM', 'HIGH')),
    evidence_summary TEXT NOT NULL,
    comparison_explanation TEXT NOT NULL,
    supporting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    contradicting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    limitations JSONB NOT NULL DEFAULT '[]'::jsonb,
    possible_model_weaknesses JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_follow_up JSONB NOT NULL DEFAULT '[]'::jsonb,
    reviewer_note TEXT NOT NULL DEFAULT 'AI-generated advisory assessment (not ground truth)',
    review_status TEXT NOT NULL DEFAULT 'advisory_completed' CHECK (
        review_status IN ('advisory_completed', 'fallback_used', 'failed')
    ),
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT unique_shadow_ai_review_obs_user UNIQUE (observation_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_shadow_ai_reviews_obs ON public.shadow_ai_reviews(observation_id);
CREATE INDEX IF NOT EXISTS idx_shadow_ai_reviews_user ON public.shadow_ai_reviews(user_id, reviewed_at DESC);

ALTER TABLE public.shadow_ai_reviews ENABLE ROW LEVEL SECURITY;

-- Users may read, insert, and update only their own advisory AI reviews.
-- AI reviews cannot read or modify shadow_review_labels (human ground truth).
CREATE POLICY "Users read own shadow AI reviews"
    ON public.shadow_ai_reviews
    FOR SELECT
    TO authenticated
    USING (auth.uid() = user_id);

CREATE POLICY "Users insert own shadow AI reviews"
    ON public.shadow_ai_reviews
    FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users update own shadow AI reviews"
    ON public.shadow_ai_reviews
    FOR UPDATE
    TO authenticated
    USING (auth.uid() = user_id)
    WITH CHECK (auth.uid() = user_id);
