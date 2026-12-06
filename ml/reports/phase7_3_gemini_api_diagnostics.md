# Phase 7.3: Gemini API Diagnostics

## Configuration & Model Verification
- **Configured Model:** `gemini-3.1-flash-lite` (via `resolveGeminiConfig`, configurable via `GEMINI_MODEL` / `AI_MODEL`).
- **Endpoint:** `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent`.
- **Generation Settings:** `responseMimeType: "application/json"`, `temperature: 0.1`, `maxOutputTokens: 900`, `STAGE_TIMEOUT_MS: 18000`.
- **Local Env Status:** `GEMINI_API_KEY` is unset locally (`False`); live key resides in Supabase Edge Function Secrets on `twrdubnndhgbqlaeeabl`.

## Structured Diagnostics Added
`shadowAiReviewer.ts` now returns a secret-free `diagnostics` object containing `request_received`, `observation_id`, `gemini_model`, `stage_a_status`, `stage_b_status`, `stage_a_http_status`, `stage_a_finish_reason`, `stage_a_validation`, `stage_b_http_status`, `stage_b_finish_reason`, `stage_b_validation`, and `duration_ms`.
Explicit error codes cover `GEMINI_SAFETY_BLOCKED`, `GEMINI_EMPTY_RESPONSE`, `GEMINI_INVALID_JSON`, `GEMINI_SCHEMA_VALIDATION_FAILED`, `GEMINI_INVALID_API_KEY`, `QUOTA_EXHAUSTED`, `RATE_LIMITED`, `TIMEOUT`, and `MODEL_UNAVAILABLE`.
