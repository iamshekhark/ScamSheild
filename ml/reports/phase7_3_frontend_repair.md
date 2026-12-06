# Phase 7.3: Frontend Repair (`ShadowAiReviewPanel.tsx`, `ShadowEvaluation.tsx`, `supabase.ts`)

## Repairs Implemented
1. **`dashboard/src/lib/supabase.ts`:** Raised `EDGE_FUNCTION_TIMEOUT_MS` from `28000` ms to `45000` ms so `fetchWithTimeout` does not abort 2-stage Gemini calls prematurely.
2. **`dashboard/src/components/ShadowAiReviewPanel.tsx`:**
   - Parses `error.context.json()` on non-2xx Edge Function responses to display exact `error_code` and `error_message`.
   - Displays Stage A and Stage B loading progress indicators.
   - Distinguishes `Completed` vs `Partial (Stage A Only)` vs failed reviews; preserves previous completed reviews if a retry fails; never renders failed API calls as AI assessments.
   - Displays `gemini_model`, `reviewed_at`, and `diagnostics.duration_ms`.
3. **`dashboard/src/components/ShadowEvaluation.tsx`:**
   - Added best-effort loading of `shadow_ai_reviews` rows during `loadShadowData` so saved advisory reviews persist across page reloads.
   - Added smooth scroll-into-view when clicking **Review** or **Review with Gemini AI**.
