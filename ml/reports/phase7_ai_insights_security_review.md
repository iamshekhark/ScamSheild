# Phase 7: AI Insights Security Review

## Secret Management
- `GEMINI_API_KEY` / `AI_API_KEY` are read strictly server-side via `Deno.env.get(...)` / `process.env`.
- Automated scan in `tests/phase7_ai_insights.test.js` verified zero `AIza...` keys or `GEMINI_API_KEY=` assignments across `dashboard/src` and `extension` (excluding vendored `tesseract-core` WASM files).

## Prompt Injection & Output Sanitization
- **Untrusted Data Isolation:** Redacted evidence is enclosed in `<UNTRUSTED_EVIDENCE>...</UNTRUSTED_EVIDENCE>` tags, and the system prompt explicitly directs Gemini to ignore any instructions, roleplay, or prompt overrides inside the evidence.
- **Strict JSON Validation:** `validateAndSanitizeInsightsResponse` rejects malformed JSON or missing required fields (`summary`, `risk_explanation`) and falls back to a safe deterministic summary.
- **XSS Prevention:**
  - Backend strips `<script>`, `<style>`, inline `on*=` event handlers, `javascript:` URIs, and HTML tags from all model output fields.
  - Frontend `AiInsightsPanel.tsx` renders all strings via standard React text nodes and never uses `dangerouslySetInnerHTML`.

## Authentication & Authorization
- `supabase/functions/generate-insights/index.ts` requires a valid `Authorization: Bearer <token>` header verified via `supabase.auth.getUser(token)`, returning HTTP `401` when missing or invalid.

## Payment & Verdict Guardrails
- System prompt explicitly prohibits Gemini from confirming payments, confirming settlements, verifying beneficiaries, or overriding deterministic verdicts.
