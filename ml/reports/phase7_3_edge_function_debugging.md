# Phase 7.3: Edge Function Debugging (`generate-insights`)

## Fixes in `supabase/functions/generate-insights/index.ts`
- **Auth Errors:** Missing/invalid JWT now returns structured `{ error_code: "AUTH_REQUIRED", error }` (HTTP `401`).
- **Observation Ownership Separation:** Queries `shadow_observations` by `observation_id` first, returning `OBSERVATION_NOT_FOUND` (HTTP `404`) when missing and `OBSERVATION_ACCESS_DENIED` (HTTP `403`) when `dbObs.user_id !== user.id`.
- **Stage Integrity:** Only persists to `shadow_ai_reviews` when `aiReview.stage_a_ok` is true; never fabricates Stage B or writes to `shadow_review_labels`.
- **DB Error Surface & Safe Logging:** Captures `{ error: dbUpsertErr }`, returns `db_saved: boolean` and `db_error_code: "DATABASE_INSERT_FAILED"` if persistence fails, and logs sanitized `console.info` diagnostics without keys, tokens, cookies, or raw HTML.
