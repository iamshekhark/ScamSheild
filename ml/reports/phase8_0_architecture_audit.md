# Phase 8.0 — Full Architecture Audit

## 1. Existing Architecture & Reusable Components
- **Chrome MV3 Extension (`extension/`):**
  - `manifest.json` (`v2.0.0`): `activeTab`, `storage`, `contextMenus`, `scripting`, `webNavigation`, `tabs`, `notifications`.
  - `background.js`: Listens to `webNavigation.onCommitted`, `onHistoryStateUpdated`, `tabs.onUpdated`, and `runtime.onMessage`; runs `ScamEngine` (`rules.js`) and `ScamStorage` (`storage.js`).
  - `rules.js`: Unified deterministic engine for URL, text, email, UPI VPA, QR URI, payment message, and screenshot OCR text.
  - `storage.js` / `auth.js` / `api.js`: `chrome.storage.local` wrapper, Supabase auth helpers, and Edge Function client.
- **Dashboard (`dashboard/src/`):**
  - React 18 + TypeScript + Vite with 11 lazy-loaded tabs (`overview`, `website-inspector`, `shadow-evaluation`, `payment-verification`, `email-connections`, `email-protection`, `notifications`, `analytics`, `insights`, `history`, `settings`).
  - Reusable `AiInsightsPanel.tsx` and `ShadowAiReviewPanel.tsx`.
- **Supabase Backend (`supabase/`):**
  - 9 migrations (`20261018` through `20261127`) with RLS on `scan_history`, `user_preferences`, `payment_scan_results`, `email_scan_results`, `shadow_observations`, `shadow_review_labels`, and `shadow_ai_reviews`.
  - Shared backend modules: `detectionEngine.ts`, `aiInsightsEngine.ts`, `shadowAiReviewer.ts`, `cors.ts`, `authHelper.ts`.

## 2. Known Gaps & Bugs Identified
1. **Payment Scam Detection (Phase 8.1):** Needs stronger contextual coverage for fake UPI collect approvals, QR-to-receive claims, fake customer-care numbers, fake payment recovery links, fake UTR formats, and standardized 6-state payment status labels (`SAFE INDICATION`, `SUSPICIOUS`, `HIGH RISK`, `CRITICAL`, `UNKNOWN`, `VERIFICATION UNAVAILABLE`).
2. **Dashboard UX & Website Activity (Phase 8.2):** No dedicated **Website Activity** page (domain, visit count, inspection status, risk history, detail view) or **Privacy Controls** / **Extension Connection** section.
3. **Extension MV3 Reliability (Phase 8.3):** `inFlightTabScans` and `lastNotifiedTabKey` are in-memory `Map`s (reset on SW suspension); `tabs.onRemoved` does not clean `tab_scan_<id>`; `api.js` lacks bounded exponential-backoff retries, request timeouts, and persistent offline queue.
4. **Extension Popup UI/UX (Phase 8.4):** Needs explicit `scanning`, `completed`, `error/retry`, and `unknown/unavailable` states, expandable evidence, and direct links to dashboard Website Activity / Connection / Settings.
5. **Opt-In Extension-to-Website Sync (Phase 8.5):** No pairing-code exchange, scoped revocable device credentials, `extension_devices`, `website_visit_events`, or `user_privacy_settings` tables/endpoints yet.

## 3. Security Controls to Preserve
- Never collect passwords, form fields, cookies, tokens, UPI PINs, OTPs, raw HTML, or screenshots.
- Never synchronize incognito tabs or `chrome://` / extension-internal pages.
- Keep ML shadow-only (`production_active: false`) and Gemini advisory-only.
- Do not deploy to production or modify production DB without separate explicit approval.

## 4. Implementation Order
`8.0 (Audit)` → `8.1 (Payment Detection)` → `8.2 (Dashboard UX)` → `8.3 (Extension Reliability)` → `8.4 (Extension Popup)` → `8.5 (Pairing & History Sync)` → `8.6 (E2E Integration)` → `8.7 (Final QA & Reports)`.
