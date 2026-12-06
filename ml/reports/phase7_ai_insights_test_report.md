# Phase 7: AI Insights Test Report

## Executed Commands
1. `npm --prefix dashboard run build` -> **Exit 0** (`138 modules transformed`, `dist/assets/AiInsightsPanel-CkGFMiTW.js` built cleanly).
2. `node --test tests/phase7_ai_insights.test.js tests/phase6_2_edge_function_diagnosis.test.js tests/phase6_payment_verification.test.js tests/payment_verification.test.js tests/ocr_engine.test.js tests/phase5_11_runtime_audit.test.js tests/phase5_10_verification.test.js tests/rules.test.js tests/website_inspector_security.test.js` -> **Exit 0 (`68/68` passing, `0` failing)**.

## Phase 7 Test Coverage (`tests/phase7_ai_insights.test.js` — 12/12 passing)
- **Test 1:** Gemini successful structured JSON response across all 5 modules (`website`, `message`, `email`, `ocr`, `payment`).
- **Test 2:** HTTP `429` rate limit handling (`RATE_LIMITED` + deterministic fallback).
- **Test 3:** Free-tier quota exhaustion (`RESOURCE_EXHAUSTED` -> `QUOTA_EXHAUSTED`, single upstream attempt, no retry loop).
- **Test 4:** `5xx` handling (1 transient retry on `503` + graceful `PROVIDER_ERROR` fallback on persistent `500`).
- **Test 5:** Request timeout (`AbortError` -> `TIMEOUT` + fallback).
- **Test 6:** Missing or rejected `401` API key (`AI_NOT_CONFIGURED`).
- **Test 7:** Disallowed non-free-tier model (`gpt-4o`) and HTTP `404` model unavailable (`MODEL_UNAVAILABLE`, no silent upgrade).
- **Test 8:** Malformed JSON and missing required fields (`INVALID_OUTPUT` + deterministic fallback).
- **Test 9:** Per-user rate limiting, `OVERSIZED_INPUT` guard, concurrent request deduplication, and 10-minute TTL cache hit + expiration.
- **Test 10:** Privacy redaction of OTPs, UPI PINs, passwords, Bearer/JWT tokens, cookies, API keys, UTRs, phone numbers, emails, raw HTML, screenshot base64, and shadow model fields.
- **Test 11:** Prompt injection isolation (`<UNTRUSTED_EVIDENCE>`), XSS/script stripping in model output, and zero API keys in `dashboard/src` and `extension`.
- **Test 12:** Integration checks for `WebsiteInspector.tsx`, `EmailProtection.tsx`, `PaymentVerification.tsx`, `AiInsights.tsx`, `AiInsightsPanel.tsx`, and `generate-insights/index.ts`.
