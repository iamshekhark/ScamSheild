# Phase 7.1: Gemini Shadow Review Architecture

## Overview
Phase 7.1 integrates an independent, two-stage Gemini Free-Tier AI reviewer directly into the existing **Shadow Mode Model Evaluation** dashboard (`dashboard/src/components/ShadowEvaluation.tsx`) without modifying production detection rules, ML thresholds, or human-reviewed ground truth.

## Components
1. **Database Migration (`supabase/migrations/20261127000000_phase7_1_shadow_ai_reviews.sql`)**:
   - Dedicated `public.shadow_ai_reviews` table referencing `shadow_observations(observation_id)` with `ON DELETE CASCADE` and unique `(observation_id, user_id)`.
   - RLS restricts `SELECT`, `INSERT`, and `UPDATE` strictly to `auth.uid() = user_id`.
   - Completely isolated from `public.shadow_review_labels` (human ground truth).
2. **Two-Stage Reviewer Engine (`supabase/functions/_shared/shadowAiReviewer.ts`)**:
   - Reuses `resolveGeminiConfig`, `sanitizeAndRedactEvidence`, and `stripHtmlAndScripts` from `supabase/functions/_shared/aiInsightsEngine.ts`.
   - Executes Stage A (blind evidence assessment) followed by Stage B (shadow model comparison), validating both JSON responses against strict schemas and enum allowlists.
   - Enforces per-user rate limits, per-observation 15s cooldown & 5-request cap, 10,000-byte input cap, 700-token output cap per stage, SHA-256 caching (10m TTL), and concurrent request deduplication.
3. **Edge Function Endpoint (`supabase/functions/generate-insights/index.ts`)**:
   - Adds `POST { action: "review_shadow_observation", observation_id }` behind JWT authentication and `shadow_observations.user_id = user.id` ownership verification.
   - Persists advisory records only to `shadow_ai_reviews` (never `shadow_review_labels`).
4. **Dashboard UI (`dashboard/src/components/ShadowAiReviewPanel.tsx` & `ShadowEvaluation.tsx`)**:
   - Adds `"Review with Gemini AI"` buttons, 4-way visual separation (Deterministic Engine, Shadow Model, Gemini AI Advisory, Human Ground Truth), error/quota/cooldown handling, and `"Use AI assessment as review reference"` (populates draft notes only).
