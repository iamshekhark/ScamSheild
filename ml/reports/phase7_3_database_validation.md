# Phase 7.3: Database Validation (`shadow_ai_reviews`)

## Schema & Payload Alignment
Verified `supabase/migrations/20261127000000_phase7_1_shadow_ai_reviews.sql` against the upsert payload in `generate-insights/index.ts`:
- Required columns matched: `observation_id`, `user_id`, `review_version`, `gemini_model`, `independent_category`, `comparison_outcome`, `potential_error_type`, `ai_certainty`, `evidence_summary`, `comparison_explanation`, `supporting_evidence`, `contradicting_evidence`, `missing_evidence`, `limitations`, `possible_model_weaknesses`, `recommended_follow_up`, `reviewer_note`, `review_status`, `reviewed_at`.
- Conflict key `onConflict: "observation_id,user_id"` matches `CONSTRAINT unique_shadow_ai_review_obs_user UNIQUE (observation_id, user_id)`.
- RLS policies enforce `auth.uid() = user_id` for `SELECT`, `INSERT`, and `UPDATE`.
- Note: Per Phase 7.3 constraints (*"Do not apply migrations remotely without explicit authorization"*), no remote DB migration was executed in this phase.
