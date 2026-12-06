# Phase 7: AI Insights Architecture

## Overview
ScamShield Phase 7 adds an **evidence-grounded, privacy-redacted Gemini Free-Tier AI Insights** layer across the existing inspection workflows without altering any deterministic detection rules, ML thresholds, SSRF guards, or payment verification logic.

## Core Design Principle
- **Explanation Assistant Only:** Gemini explains existing detection evidence, social engineering tactics, safe next steps, and limitations.
- **Deterministic Independence:** Risk scores, verdicts, SSRF checks, and PayU beneficiary/settlement states remain 100% independent of Gemini availability.

## Component Map
1. **Backend Engine (`supabase/functions/_shared/aiInsightsEngine.ts`)**:
   - `resolveGeminiConfig`: Selects `GEMINI_MODEL || AI_MODEL || "gemini-2.5-flash"` from server-side env vars; enforces a strict free-tier model allowlist (`gemini-2.5-flash`, `gemini-2.5-flash-lite`, `gemini-2.5-pro`).
   - `sanitizeAndRedactEvidence` / `redactSensitiveContent`: Redacts OTPs, PINs, passwords, Bearer/JWT tokens, cookies, API keys, phone numbers, email addresses, UTR/transaction IDs, and strips raw HTML/shadow-model fields before prompt construction.
   - `buildEvidenceGroundedPrompt`: Wraps redacted JSON evidence in `<UNTRUSTED_EVIDENCE>` delimiters and instructs Gemini to ignore embedded instructions and never fabricate domain, SSL, or bank settlement facts.
   - `validateAndSanitizeInsightsResponse`: Parses JSON, enforces the strict schema (`summary`, `risk_explanation`, `key_indicators`, `social_engineering_tactics`, `recommended_actions`, `things_to_avoid`, `limitations`, `confidence_note`), strips HTML/scripts, caps lengths/array sizes, and provides a deterministic fallback on malformed output.
   - `generateAiInsights`: Coordinates size limits (8,000 chars), SHA-256 redacted-evidence TTL caching (10 min), concurrent request deduplication, per-user rate limiting (default 6/min), 10s timeout, and at most 1 retry on transient `502`/`503` (never retrying `429`/quota exhaustion).
2. **Edge Function (`supabase/functions/generate-insights/index.ts`)**:
   - Preserves existing `weekly_summary` GET/POST aggregation.
   - Adds `POST { action: "explain_detection" }` protected by Supabase JWT verification.
3. **Dashboard UI (`dashboard/src/components/AiInsightsPanel.tsx`)**:
   - Reusable expandable card integrated into `WebsiteInspector.tsx`, `EmailProtection.tsx`, `PaymentVerification.tsx`, and `AiInsights.tsx`.
   - Manual user-triggered `Generate Insights` and rate-limited `Regenerate` controls.
