# ScamShield Phase 5 — Initial Architecture Audit

**Date:** 2026-11-26  
**Scope:** Complete audit of Extension MV3, React SOC Dashboard, Supabase Edge Functions, and ML Pipelines prior to Phase 5 Website Inspector & Website Content Classifier implementation.

---

## 1. Chrome MV3 Extension (`extension/`)
- **Files**: `background.js`, `rules.js`, `ml_inference.js`, `content_guard.js`, `popup.js`, `api.js`, `storage.js`, `ocr/ocr_engine.js`.
- **Current Flow**: `content_guard.js` extracts sanitized DOM signals (`title`, `bodyText`, `hasPasswordInput`, `hasPaymentKeywords`, `externalFormAction` via `getRegistrableDomain`). `background.js` runs `ScamEngine.scanUrl` + `ScamEngine.scanText(..., { context: "webpage" })` + `mergeLayeredResults`.
- **Previous False Positives Resolved**:
  - `paytmpayments.com` added to official Paytm domains; `PRIZE_ADVANCE_FEE` made contextual/negation-aware (IRCTC); `context: "webpage"` isolated from `text_email` ML (Amazon); `content_guard.js` `SIGNAL:` schema normalized.

---

## 2. React SOC Dashboard (`dashboard/src/`)
- **Structure**: Lazy-loaded tab architecture in `App.tsx` (`overview`, `payment-verification`, `email-connections`, `email-protection`, `notifications`, `analytics`, `insights`, `history`, `settings`).
- **Design System**: Dark SOC theme (`styles.css`, `.card`, `.btn-primary`, `.input-field`, `--accent-cyan`, `--text-muted`).
- **Auth & API**: Uses `supabase` client (`lib/supabase.ts`), `fetchWithTimeout`, `supabase.functions.invoke(...)`, and `localMockClient` fallback.
- **Gap**: No dedicated **Website Safety Inspector** tab/workflow in the dashboard for inspecting an arbitrary URL with live server-side fetch, redirect trace, form/payment inspection, and 6-section expandable evidence report.

---

## 3. Supabase Backend (`supabase/functions/`)
- **Reusable Shared Modules**: `_shared/cors.ts`, `_shared/authHelper.ts`, `_shared/detectionEngine.ts` (`isPrivateOrReservedHost`, `analyzeUrlIntelligence`, `analyzeTextAndEmailIntelligence`, `calculateDeterministicScore`, `combineHybridScore`), `_shared/geminiClient.ts`.
- **Gap**: `analyze-scam` evaluates a submitted URL string or text snippet, but does **not** safely fetch/inspect the live webpage HTML, redirects, forms, scripts, or embedded UPI/payment elements in an SSRF-hardened sandbox.

---

## 4. Existing ML Models (`ml/`)
- **Active Extension Models (Shadow-Gated)**: `url_classifier.json`, `text_email_classifier.json`, `payment_classifier.json` (`v2.1.0`).
- **Candidate Models (`production_active: false`)**: `url-model-v1.0.0`, `email-model-v1.0.0`, `url-model-v2.0.0`, `email-model-v2.0.0`, `ocr-scam-model-v1.0.0`, `message-model-v1.0.0`.
- **Gap**: No dedicated **Website Content Classifier** (`website_content`) exists—website DOM text was previously evaluated only by deterministic rules (after isolating `text_email`). `url-model-v2.0.0` also had `1` FP on `netbanking.hdfcbank.com/netbanking/` due to structural-only features lacking lexical n-grams.
