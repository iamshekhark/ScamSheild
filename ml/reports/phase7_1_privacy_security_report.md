# Phase 7.1: Privacy & Security Report

## Pre-Transmission Redaction
- Both Stage A and Stage B payloads pass through `sanitizeAndRedactEvidence` (`aiInsightsEngine.ts`), redacting OTPs, PINs, passwords, Bearer/JWT tokens, cookies, API keys, phone numbers, email addresses, UTRs, and blocking internal keys (`raw_html`, `screenshot_base64`, `cookies`, `service_role_key`, `payu_salt`, etc.).
- Raw HTML and raw screenshots are never transmitted or stored in `shadow_ai_reviews`.

## Prompt Injection & Output Security
- Untrusted inspection evidence and model metadata are wrapped in `<UNTRUSTED_EVIDENCE>` and `<UNTRUSTED_METADATA>` delimiters with explicit ignore-embedded-instructions directives.
- `validateStageAOutput` and `validateStageBOutput` enforce strict JSON parsing, allowlisted keys (rejecting unexpected fields), enum validation, string/array length limits, and HTML/script/XSS stripping (`stripHtmlAndScripts`).
- `ShadowAiReviewPanel.tsx` renders all fields as plain React text nodes (no `dangerouslySetInnerHTML`).

## Access Control, RLS & Rate Limiting
- `generate-insights` requires a valid JWT (`supabase.auth.getUser(token)`) and verifies `shadow_observations.user_id = user.id` before running a review.
- `shadow_ai_reviews` enforces RLS (`auth.uid() = user_id` for `SELECT`/`INSERT`/`UPDATE`).
- Per-observation cooldown (15s) and cap (5 requests/user/observation), per-user rate limit (`AI_RATE_LIMIT_PER_MIN`), 10,000-byte payload limit, 700-token output cap, and 25s timeout prevent free-tier quota abuse.
