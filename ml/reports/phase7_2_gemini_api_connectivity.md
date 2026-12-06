# Phase 7.2: Gemini API Connectivity

## Configuration Audit
- **Configured Default Model:** `gemini-3.1-flash-lite` (resolved via `resolveGeminiConfig` in `supabase/functions/_shared/aiInsightsEngine.ts`).
- **Endpoint:** `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent` with `responseMimeType: "application/json"`, `maxOutputTokens: 700`, `temperature: 0.1`, `timeoutMs: 25000`.
- **Local Environment Status:** `GEMINI_API_KEY=False`, `AI_API_KEY=False`, `GEMINI_MODEL=False`.
- **Model Allowlist Enforcement:** Verified via `7.2-1` that non-allowlisted or paid models (e.g., `gpt-4o`) are rejected with `MODEL_UNAVAILABLE` without silent upgrades or automatic model switching.

## Live Connectivity Status
- **Local Test Runner:** **BLOCKED** (`7.2-4` skipped because `GEMINI_API_KEY` is not set in the local environment after key rotation).
- **Prior Live Observation:** Phase 7 Website Inspector (`generate-insights`) was previously observed returning a live structured JSON response from `gemini-3.1-flash-lite` in the user's Supabase project (`twrdubnndhgbqlaeeabl`), confirming API compatibility and structured output support on that account.
