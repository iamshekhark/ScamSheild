# Phase 7: Gemini Free-Tier Configuration

## Model Selection
- **Default Model:** `gemini-3.1-flash-lite` (low-latency free-tier model; configured via `GEMINI_MODEL` or `AI_MODEL` server-side environment variables).
- **Allowlisted Free-Tier Models:** `gemini-3.1-flash-lite`, `gemini-3.5-flash-lite`, `gemini-3.8-flash`, `gemini-3.6-flash`, `gemini-2.5-flash`, `gemini-2.5-flash-lite`, `gemini-2.5-pro`.
- **No Silent Upgrades:** Non-allowlisted or paid third-party models (e.g., `gpt-4o`) are rejected with `MODEL_UNAVAILABLE` rather than silently switching providers or billing tiers.
- **Output & Prompt Caps:**
  - Maximum evidence payload: `8000` characters (`OVERSIZED_INPUT` if exceeded).
  - Maximum per-field prompt text: `3500` characters (truncated).
  - Maximum output tokens: `700`.
  - Default request timeout: `25000` ms (`AI_TIMEOUT_MS`).

## Free-Tier Usage Optimization
- **Manual Trigger Only:** No automatic background Gemini calls during scanning.
- **TTL Caching:** Identical redacted evidence is cached in memory for 10 minutes (`CACHE_TTL_MS`), avoiding duplicate API calls and preserving per-user quota.
- **Request Deduplication:** Concurrent identical requests share a single upstream Gemini call.
- **Per-User Rate Limiting:** Default `6` requests/minute/user (`AI_RATE_LIMIT_PER_MIN`), enforced before upstream calls.
- **Controlled Retries:** At most 1 retry for transient `502`/`503` or network errors; never retries `429` rate limits, `RESOURCE_EXHAUSTED` quota exhaustion, `401`/`403`, or `404`.

## Current Environment Status
- Local `GEMINI_API_KEY`, `AI_API_KEY`, and `AI_MODEL` environment variables are currently unset.
- When `GEMINI_API_KEY` is unset, `generateAiInsights` returns `AI_NOT_CONFIGURED` with a deterministic fallback explanation.
- No fixed RPM/RPD quota numbers are assumed in code, as Gemini free-tier limits vary by model and Google AI Studio project.
