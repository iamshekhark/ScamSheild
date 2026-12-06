# Phase 7.3: Root Cause Analysis

## Observed Symptom
Clicking **"Review with Gemini AI"** in `ShadowEvaluation.tsx` / `ShadowAiReviewPanel.tsx` remained in `"Running 2-Stage Gemini Review..."` or failed without surfacing specific error details.

## Root Causes Identified
1. **Client Global Fetch Timeout (`dashboard/src/lib/supabase.ts`):**
   - `fetchWithTimeout` aborted `/functions/v1/` calls at `EDGE_FUNCTION_TIMEOUT_MS = 28000` ms (`15000` ms originally), cutting off sequential 2-stage Gemini calls (`Stage A + Stage B`) before `generate-insights` could finish.
2. **Non-2xx Error Body Swallowed (`dashboard/src/components/ShadowAiReviewPanel.tsx`):**
   - When `generate-insights` returned HTTP `400`/`401`/`403`/`404`/`429`, `supabase.functions.invoke()` returned `data: null` and `FunctionsHttpError`. The UI did not parse `error.context.json()`, discarding `error_code` and `error_message`.
3. **Missing Gemini `finishReason` / `MAX_TOKENS` / Safety Diagnostics (`supabase/functions/_shared/shadowAiReviewer.ts`):**
   - `MAX_OUTPUT_TOKENS = 450` risked truncating Stage A/B JSON, and `callGeminiJsonStage` did not inspect `promptFeedback.blockReason` or `candidates[0].finishReason` (`SAFETY`, `MAX_TOKENS`).
   - Failed Stage A calls returned a fallback `INSUFFICIENT_EVIDENCE` object instead of `review: null` with `review_status: "failed"`, and Stage B failures returned a synthetic `UNCERTAIN` comparison instead of `review_status: "partial"` with `model_comparison: null`.
4. **Silent DB Upsert & Missing Reload Hydration (`generate-insights/index.ts`, `ShadowEvaluation.tsx`):**
   - `supabase.from("shadow_ai_reviews").upsert(...)` returns `{ error }` rather than throwing, so `try/catch` ignored DB errors without surfacing `db_saved` / `DATABASE_INSERT_FAILED`.
   - `ShadowEvaluation.tsx` did not load existing `shadow_ai_reviews` rows on refresh.
