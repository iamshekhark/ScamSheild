# ScamShield Website Intelligence — Architecture Audit & Implementation Plan (Phase 0)

**Date:** 2026-12-08  
**Status:** `ARCHITECTURE_AUDIT_COMPLETE` (Phase 0 only — no production code modified)  
**Scope:** Complete repository reconnaissance, runtime boundary mapping, reusable assets, gap analysis, security risks, and staged implementation plan for upgrading ScamShield's Website Inspector into an Advanced Website Intelligence, Form Extraction & Phishing Detection System.

---

## 1. Executive Summary

ScamShield currently operates as a multi-surface platform consisting of:
1. **Chrome Extension (Manifest V3)** for real-time local URL/DOM/text/payment/OCR scanning and tab blocking.
2. **React + Vite SOC Dashboard** (`dashboard/`) featuring the `WebsiteInspector` UI component and `LocalMockClient` / Supabase client.
3. **Supabase Edge Functions (Deno)** (`supabase/functions/inspect-website/index.ts`) providing SSRF-hardened static HTML fetching, regex-based HTML parsing, deterministic scoring (`_shared/detectionEngine.ts`), optional Gemini AI hybrid analysis (`_shared/geminiClient.ts`), threat-intelligence lookup (`threat_intelligence` table), and non-blocking shadow observation logging (`shadow_observations` table).
4. **Python / FastAPI ML & Shadow Service** (`ml/shadow_service/app.py`) serving calibrated shadow-only ML models (`production_active: false`) over a bearer-authenticated HTTP API (`POST /v1/shadow/website`, `POST /v1/shadow/url`).

**Key Architectural Finding:**  
Today, **Website Inspector** runs its HTTP fetch and regex-based HTML parsing inside the **Supabase Edge Function (`inspect-website`)**, while the **Python backend (`ml/shadow_service`)** is strictly a stateless feature-scoring bridge that *never fetches URLs or parses HTML*. Furthermore, **no browser automation service (Playwright/Selenium)** exists for dynamic JS-rendered website inspection, and **local CLI tools (`deno`, `supabase`) are not installed** in this environment—while Python 3.14.6 (`fastapi`, `uvicorn`, `pydantic`, `httpx`, `bs4`, `pytest`, `joblib`, `sklearn`) and Node.js are available locally.

Per **Project Rules 10 & 11** (local college project demonstration; do not modify production Edge Functions, database schemas, migrations, secrets, model thresholds, or active model versions without explicit authorization), the upgraded Website Intelligence engine should be built cleanly as a **local Python Website Intelligence & Inspection Service** (extending `ml/` / `website_intelligence/`) that reuses ScamShield's existing SSRF rules, detection indicator taxonomy, scoring/completeness semantics, and shadow pipeline, and integrates with the local React Dashboard (`WebsiteInspector.tsx`) with full backwards compatibility for `inspect-website`.

---

## 2. Current Architecture by Runtime Component

### 2.1 Chrome Extension (`extension/`)
- **Manifest Version:** Manifest V3 (`extension/manifest.json`, v2.0.0).
- **Permissions:** `activeTab`, `storage`, `contextMenus`, `scripting`, `webNavigation`, `tabs`, `notifications`, `alarms`; host permissions for `https://*.supabase.co/*`, `http://*/*`, `https://*/*`.
- **Service Worker (`extension/background.js`):**
  - Preloads 3 offline JSON Logistic Regression models (`models/url_classifier.json`, `models/text_email_classifier.json`, `models/payment_classifier.json`) via `extension/ml_inference.js` (`ScamML`).
  - Runs `runAutomaticScan(tabId, rawUrl, domSignals)` with 5-minute `GUARD_CACHE_TTL_MS` caching (`storage.js`) and in-flight deduplication (`inFlightTabScans`).
  - Merges Layer 1 (URL) + Layer 2 (DOM/text) via `mergeLayeredResults()`, enforcing a deterministic authority guard (blocks only when `CRITICAL`, `score >= 75`, and strong deterministic HIGH/CRITICAL indicators exist).
- **Content Script (`extension/content_guard.js`):**
  - Runs at `document_idle` on `http://*/*` and `https://*/*`.
  - Extracts only sanitized structural signals (`extractSanitizedSignals()`): `url`, `title` (≤160 chars), `hasPasswordInput`, `hasPaymentKeywords`, `externalFormAction` (first external `<form action>` hostname compared via `getRegistrableDomain()`), and visible `bodyText` (≤1500 chars). Never reads input values, hidden field values, or cookies.
  - Renders Shadow DOM warning banners or blocking overlays (`SHOW_GUARD_WARNING`).
- **API & Rules (`extension/api.js`, `extension/rules.js`, `extension/popup.js`):**
  - `ScamApi` supports `offline` mode (local `ScamEngine`) and cloud mode (`analyze-scam`, `verify-payment-risk`, `extension-sync`, `get-scan-history`, `submit-feedback`).

### 2.2 React / Vite Dashboard (`dashboard/`)
- **Stack:** React 18.3.1, TypeScript 5.6.3, Vite 5.4.11 (`dashboard/package.json`), `@supabase/supabase-js` 2.49.1.
- **Navigation (`dashboard/src/App.tsx`):** Lazy-loads 13 tabs including `WebsiteInspector` (`website-inspector`), `ShadowEvaluation`, `WebsiteActivity`, `PaymentVerification`, `EmailProtection`, etc.
- **Website Inspector UI (`dashboard/src/components/WebsiteInspector.tsx`):**
  - Accepts an HTTP/HTTPS URL and invokes `invokeEdgeFunction<WebsiteInspectionReport>("inspect-website", { url, allow_ai: true })` via `dashboard/src/lib/supabase.ts`.
  - Displays 7 progress stages, verdict badge (`SAFE SIGNALS DETECTED`, `LOW RISK`, `SUSPICIOUS`, `HIGH RISK`, `CRITICAL RISK`, `UNVERIFIED_INCOMPLETE`, `UNABLE TO INSPECT`), Risk Score, Detection Method / Model Confidence, Inspection Completeness (`COMPLETE (STATIC HTML)`, `PARTIAL (TRUNCATED)`, `INCOMPLETE`, `FAILED`), `Checks Completed vs. Not Inspected` breakdown (`buildInspectionCoverageBreakdown`), incomplete explanation classifier (`classifyIncompleteExplanation`), Redirect History, 6 expandable sections (`url_domain`, `website_content`, `login_forms`, `payment`, `behaviour`, `ai_analysis`), `AiInsightsPanel`, and JSON copy/export.
- **Supabase Client & Local Fallback (`dashboard/src/lib/supabase.ts`):**
  - `invokeEdgeFunction()` attaches the verified session JWT and calls `supabase.functions.invoke(functionName, { body, headers })` with a 45s timeout (`EDGE_FUNCTION_TIMEOUT_MS`).
  - `LocalMockClient` handles local auth, mail-service OTP (`http://localhost:8787`), and localStorage-backed mock operations when live Supabase is not configured. (Note: `LocalMockClient.functions.invoke` does not currently implement `"inspect-website"`.)

### 2.3 Supabase Edge Function `inspect-website` (`supabase/functions/inspect-website/index.ts`)
- **Auth & CORS:** Requires `Authorization: Bearer <jwt>` validated via `supabase.auth.getUser(token)`. Uses `corsFor` / `handleCors` from `_shared/cors.ts` (allows localhost dev ports and `chrome-extension://` origins).
- **SSRF, DNS, Redirect & Size Protections:**
  - `assertSafeTarget()`: Enforces `http:`/`https:` only, blocks embedded credentials (`user:pass@`), blocks `localhost`, `.localhost`, `metadata.google.internal`, `metadata`, IPv4 private/loopback/CGNAT/link-local/multicast/non-standard encodings (hex/octal/integer), IPv6 loopback/ULA/link-local/IPv4-mapped addresses.
  - `resolveAndValidateDns()`: Resolves `A` and `AAAA` records via `Deno.resolveDns` and fails closed if resolution fails, returns 0 addresses, or resolves to any private/reserved IP.
  - `safeFetchWithRedirects()`: Manual redirect loop (`MAX_REDIRECTS = 5`), loop detection (`visitedUrls`), executable download URL blocking (`.exe`, `.apk`, `.msi`, `.bat`, `.scr`, `.dmg`, `.pkg`), HTTP IP pinning with `Host` header, post-connect DNS revalidation for HTTPS, `FETCH_TIMEOUT_MS = 8000`, `credentials: "omit"`, blocked binary `Content-Type` headers, and streaming body cap (`MAX_BODY_BYTES = 512 * 1024`) via `readBodyWithCapWithStatus()` which tracks `truncated`.
- **HTML Parsing (`parseUntrustedHtml`):**
  - Pure regex parsing (no DOM parser): extracts `<title>`, `meta[name=description]`, `og:title`, `<noscript>`, stripped visible text (≤3500 chars), SPA shell markers (`#root`, `#app`, `__NEXT_DATA__`, `ng-version`, `<script src=...>`), `hasPasswordInput` (`<input type=password>`), `hasOtpInput` (text regex), `hasCardInput` (text regex), `externalFormHosts` (`<form action="...">` compared via a 8-TLD `getRegistrableDomain()`), `upiMatches`, `executableLinks`, and `hasPopupScript`.
- **Scoring, Threat Intel, AI & Completeness:**
  - Calls `analyzeUrlIntelligence(finalUrl)` and `analyzeTextAndEmailIntelligence(title + bodyText)` from `_shared/detectionEngine.ts`.
  - Queries `threat_intelligence` table for `urlIntel.normalizedDomain` and `finalDomain`. *(Observed bug: line 856 references `finalHost` which is not declared in `inspect-website/index.ts`.)*
  - Calls `calculateDeterministicScore(indicators)` and `combineHybridScore(ruleScore, indicators, aiRes)` (with optional `callGeminiAnalysis`).
  - Computes `assessInspectionCompleteness()` and downgrades `SAFE SIGNALS DETECTED` / `LOW RISK` (`score <= 20`) to `UNVERIFIED_INCOMPLETE` if `incomplete`, `failed`, `partial`, `response_truncated`, `!static_html_analysis_complete`, or `threatIntelStatus` is `unavailable`/`not_checked`.
- **Shadow Telemetry:** Non-blocking call to `SHADOW_BRIDGE_URL/v1/shadow/website` (1500ms timeout) and upsert to `shadow_observations` (`raw_html_stored: false`, `pii_redacted: true`, 90-day `expires_at`).

### 2.4 Shared Detection Engine (`supabase/functions/_shared/detectionEngine.ts`)
- **Brand & OAuth Registries:** `TRUSTED_BRANDS` (19 brands with official domains and lookalike tokens), `VERIFIED_OAUTH_PROVIDERS` (LinkedIn, Google, Apple, Microsoft, GitHub).
- **URL Intelligence (`analyzeUrlIntelligence`):** Detects `UNSAFE_URI_SCHEME`, `MALFORMED_URL`, `PRIVATE_NETWORK_TARGET`, `USERINFO_CREDENTIAL_SPOOFING`, `RAW_IP_DESTINATION`, `PUNYCODE_HOMOGRAPH`, `OBFUSCATED_SHORTENER_URL`, `RISKY_TLD`, `BRAND_TYPOSQUAT`, `BRAND_SUBDOMAIN_DECEPTION`, `BRAND_LOOKALIKE_EDIT_DISTANCE`.
- **Text/Email Intelligence (`analyzeTextAndEmailIntelligence`):** Detects `CREDENTIAL_HARVESTING_OTP` (with negation guard), `REVERSE_COLLECT_UPI_FRAUD`, `DIGITAL_ARREST_EXTORTION`, `JOB_TASK_FRAUD`, `PRIZE_ADVANCE_FEE`, `FINANCIAL_FRAUD_INVOICE`, `INVESTMENT_CRYPTO_FRAUD`, `TECH_SUPPORT_EXTORTION`, `COURIER_CUSTOMS_EXTORTION`, `KYC_ACCOUNT_SUSPENSION_PHISH`, `PSYCHOLOGICAL_URGENCY`.
- **Hybrid Scoring (`calculateDeterministicScore`, `combineHybridScore`):**
  - Deduplicates indicators by `indicator_type` (keeping highest confidence).
  - Weights: `critical=90`, `high=70`, `medium=30`, `low=10`, combined as `min(100, max(maxWeight, round(totalScore * 0.75)))`.
  - Enforces **Deterministic Floor**: AI cannot downgrade `high` (≥70) or `critical` (≥90) deterministic findings.

### 2.5 Python ML & Shadow Inference Service (`ml/`)
- **Shadow Service (`ml/shadow_service/app.py`, `contract.py`):**
  - FastAPI app with `MAX_REQUEST_BYTES = 64 * 1024`, bearer token auth (`SHADOW_BRIDGE_TOKENS`), sliding-window rate limiter (`120/min`), SHA-256 artifact integrity verification against `ml/artifacts/registry.json`, and strict refusal to load any model with `production_active: true`.
  - Endpoints: `GET /health`, `GET /ready`, `POST /v1/shadow/url`, `POST /v1/shadow/website`.
  - Accepts `ShadowWebsiteRequest` (`shadow-feature-contract-v1`): pre-extracted `url`, `title`, `body_text`, `has_password_input`, `has_otp_input`, `has_card_input`, `external_form_action`, `external_link_ratio`, `redirect_count`, `has_suspicious_download`, `has_upi_id`, `has_phone_number`, `is_https`. **Does not fetch URLs or parse HTML.**
- **Website ML Models (`ml/website_model/`):**
  - `website-content-model-v1.0.0` (`features.py`: 14 structured DOM/content features + TF-IDF)
  - `website-content-model-v1.1.0` & `v1.2.0` (`features_v5_1.py`: URL char TF-IDF + title/body word TF-IDF + 24 URL/DOM structured features)
  - All marked `production_active: false` in `ml/artifacts/registry.json`.
- **PSL & PII Utilities:**
  - `ml/datasets/prepare_datasets.py` provides `extract_registrable_domain()` and `scrub_pii()`.
  - `ml/website_model/shadow_pipeline.py` provides `privacy_safe_url()` and `redact_sensitive_text()`.

### 2.6 Operations by Runtime Location

| Operation | Chrome Extension | React Dashboard | Supabase Edge (`inspect-website`) | Python Backend (`ml/shadow_service`) | Browser Automation |
|---|---|---|---|---|---|
| URL validation & heuristics | Yes (`rules.js`) | Client syntax check only | Yes (`detectionEngine.ts`) | URL featurization only | None |
| SSRF / DNS / Redirect fetch | Browser navigation | No | Yes (`safeFetchWithRedirects`) | **No** (no fetcher) | None |
| Static HTML parsing | Live DOM (`content_guard.js`) | No | Regex-only (`parseUntrustedHtml`) | **No** | None |
| Form & field extraction | Boolean `hasPasswordInput` + first `externalFormAction` | Displays `sections.login_forms` | Boolean `hasPasswordInput`/`hasOtpInput`/`hasCardInput` + `externalFormHosts` | **No** (receives booleans only) | None |
| JS-rendered / Dynamic DOM | Live DOM (`document_idle`) | No | **No** (flags SPA shell as `incomplete`) | **No** | **None** (`playwright` not installed) |
| Iframe & 3rd-party forms | No | No | **No** | **No** | None |
| Deterministic scoring & AI | Local `ScamEngine` + `ScamML` | Renders report + `AiInsightsPanel` | `detectionEngine.ts` + Gemini AI | Shadow ML only (`production_active: false`) | None |
| Threat Intel lookup | No | No | `threat_intelligence` table | No | None |

---

## 3. Current Data Flow (Website Inspector)

```
User enters URL in Dashboard (WebsiteInspector.tsx)
  │
  ▼ invokeEdgeFunction("inspect-website", { url, allow_ai: true })
Supabase Edge Function (inspect-website/index.ts)
  ├── 1. Auth check (JWT) & CORS check
  ├── 2. safeFetchWithRedirects() [SSRF, DNS, 5 redirects, 8s timeout, 512KB cap]
  ├── 3. parseUntrustedHtml() [Regex extraction: title, bodyText, 3 form booleans, externalFormHosts, UPIs, .exe links]
  ├── 4. analyzeUrlIntelligence() + analyzeTextAndEmailIntelligence() + threat_intelligence DB lookup
  ├── 5. calculateDeterministicScore() + optional callGeminiAnalysis() + combineHybridScore()
  ├── 6. assessInspectionCompleteness() -> verdict (downgrades <=20 to UNVERIFIED_INCOMPLETE if incomplete)
  ├── 7. Non-blocking POST -> ml/shadow_service (/v1/shadow/website) + upsert -> shadow_observations
  └── 8. Returns JSON report -> WebsiteInspector.tsx renders 6 sections + Coverage Breakdown
```

---

## 4. Reusable Components & Existing Assets

1. **SSRF & URL Validation Policy (`inspect-website/index.ts` & `detectionEngine.ts`):** Private/reserved IPv4/IPv6/non-standard IP validators, cloud metadata blocking, credential-in-URL blocking, redirect loop & hop limits, executable download blocking.
2. **Detection Indicator Taxonomy & Hybrid Scoring (`detectionEngine.ts`):** `DetectionIndicator` structure, `TRUSTED_BRANDS`, `VERIFIED_OAUTH_PROVIDERS`, `calculateDeterministicScore()`, `combineHybridScore()` (deterministic floor guarantee).
3. **Completeness Semantics (`inspect-website/index.ts` & `WebsiteInspector.tsx`):** Distinct boolean flags (`response_fetch_complete`, `response_truncated`, `static_html_analysis_complete`, `dynamic_content_inspected`), `UNVERIFIED_INCOMPLETE` gating, `buildInspectionCoverageBreakdown()`.
4. **Privacy & Redaction Pipeline (`ml/website_model/shadow_pipeline.py`):** `privacy_safe_url()`, `redact_sensitive_text()`, `SENSITIVE_QUERY_KEYS`, no raw HTML storage.
5. **Shadow ML Service (`ml/shadow_service/app.py`, `contract.py`):** FastAPI app structure, sliding-window rate limiter, request size limit middleware, SHA-256 model verification, `shadow-feature-contract-v1`.
6. **Dashboard UI (`WebsiteInspector.tsx`):** Dark SOC styling, expandable section pattern, `AiInsightsPanel`, JSON copy/export, `classifyIncompleteExplanation()`.
7. **Baseline Test Suites (Observed on 2026-12-08):**
   - `npm run check`: Passed (all 8 extension JS files).
   - `npm test`: **455 tests** — **449 passed**, **0 failed**, **6 skipped** (live Supabase/env tests).
   - `pytest ml/tests -q`: **47 passed**, **0 failed**.

---

## 5. Missing Capabilities (Gap Analysis vs. Phases 1–16)

1. **No Controlled Python Website Fetching Service (Phase 1):** `ml/` has no `httpx` + `BeautifulSoup4` + `lxml` fetcher with SSRF/DNS-rebinding/redirect/size-cap protections, nor the 10 granular `inspection_completeness` statuses (`COMPLETE_STATIC`, `COMPLETE_WITH_DYNAMIC_CONTENT`, `PARTIAL`, `TRUNCATED`, `BLOCKED`, `UNREACHABLE`, `AUTHENTICATION_REQUIRED`, `CAPTCHA_PROTECTED`, `UNSUPPORTED_CONTENT`, `FAILED`).
2. **No Comprehensive Form Extraction (Phase 2):** Current regex parsing only sets 3 booleans (`hasPasswordInput`, `hasOtpInput`, `hasCardInput`) and a list of external hostnames. It does not extract individual forms, form metadata (`id`, `name`, `method`, `enctype`, `target`, `autocomplete`), individual inputs (`type`, `name`, `id`, `placeholder`, `<label>`/`aria-label`/fieldset/legend associations, `required`/`disabled`/`readonly`/validation attributes), `<select>`, `<textarea>`, or `<button>`.
3. **No Contextual Sensitive Field Classifier (Phase 3):** No 13-category classifier (`IDENTITY`, `EMAIL`, `PHONE`, `PASSWORD`, `OTP`, `BANKING`, `PAYMENT_CARD`, `UPI`, `GOVERNMENT_ID`, `ADDRESS`, `PERSONAL_INFORMATION`, `FILE_UPLOAD`, `UNKNOWN`) with confidence and evidence explanations, nor contextual disambiguation (e.g., `code` vs `verification_code` with OTP context).
4. **No Form Destination & Data-Flow Classifier (Phase 4):** No Public Suffix List (PSL)-aware registrable-domain comparison (`tldextract` is not installed; current TS/Python uses a small hardcoded TLD set), no 7-state destination classification (`SAME_ORIGIN`, `SAME_ORGANIZATION_SUBDOMAIN`, `VERIFIED_THIRD_PARTY_PROVIDER`, `CROSS_ORIGIN_UNKNOWN`, `SUSPICIOUS_EXTERNAL_DESTINATION`, `INVALID_DESTINATION`, `NOT_OBSERVABLE`), and no lookalike domain check on form actions.
5. **No Dynamic JS-Rendered Inspection (Phase 5):** `playwright` is not installed; SPA shells (`#root`, `__NEXT_DATA__`) and JS-injected forms/modals cannot be inspected.
6. **No Iframe & Embedded Form Intelligence (Phase 6):** `<iframe>` tags, `sandbox` attributes, provider recognition (Google Forms, Microsoft Forms, Typeform, Jotform), and `CROSS_ORIGIN_CONTENT_NOT_INSPECTED` reporting are absent.
7. **No Static JS Behavior Analysis (Phase 7):** External scripts, inline form creation APIs, `fetch`/`XHR` destinations, submit handlers, location redirects, and obfuscation indicators are not analyzed.
8. **No Page-Context & Brand Impersonation Separation (Phases 8–9):** No separation between `brand_mentioned`, `brand_visually_imitated`, `domain_impersonation_suspected`, `domain_ownership_verified`, and `credential_submission_destination_suspicious`.
9. **No Versioned Website Intelligence API Contract & Extended Dashboard (Phases 11–12):** Current `WebsiteInspector.tsx` lacks sections for *Information Requested* (by category), *Forms Discovered* (expandable per-form), *Submission Destination Analysis*, *Embedded Forms & Iframes*, *JavaScript & Dynamic Content*, and plain-language *Final Explanation* ("What this website asks you to provide / Where it may be sent / Why suspicious / What could not be verified").
10. **No Controlled Same-Site Linked-Page Discovery (Phase 16):** Not implemented (optional, disabled by default).

---

## 6. Security Risks & Technical Debt Identified

1. **Unbound `finalHost` Bug in `inspect-website/index.ts:856`:** Line 856 references `finalHost` which is not declared in `inspect-website/index.ts` (caught during audit; would throw `ReferenceError` at runtime if reached without prior `finalHost` definition). *(Will not touch production Edge Function without authorization per Rule 11.)*
2. **Regex HTML Parsing Fragility:** `parseUntrustedHtml()` uses regexes that can misparse nested/malformed tags, multi-line attributes, comments, or `<template>`/`<noscript>` blocks, and misses `<label for="...">` associations.
3. **DNS Rebinding & Playwright Network Isolation:** When introducing Playwright (Phase 5), standard browser networking bypasses `httpx` IP pinning unless outbound requests/navigations are intercepted via `page.route()` and validated against SSRF/private IP/metadata rules before every request.
4. **Missing Dependencies in Python Environment:** `lxml`, `playwright`, and `tldextract` are not yet installed in Python 3.14.6.
5. **Privacy Leakage Risk:** Storing or logging raw form `value` attributes, query parameters (`token`, `otp`, `email`), or raw HTML snapshots must be strictly prohibited in the new `website_intelligence` service.

---

## 7. Proposed Staged Implementation Plan

To comply with **Rules 1–16** (local college demonstration, zero regression, no unauthorized changes to production Edge Functions/DB migrations/active ML models), we will build `website_intelligence/` as a dedicated Python package exposed via a **local FastAPI Website Intelligence Service** (extending or running alongside `ml/shadow_service`) and wired into `WebsiteInspector.tsx` via a configurable local inspection endpoint (preserving full backwards compatibility with `inspect-website`).

| Stage | Scope & Deliverables | Verification Gate |
|---|---|---|
| **Stage 1** | **Phase 0 Audit (Current)** — `WEBSITE_INTELLIGENCE_ARCHITECTURE_AUDIT.md`, dependency check (`lxml`, `tldextract`, `playwright` availability). | Audit reviewed & approved before any code edits. |
| **Stage 2** | **Phase 1 & 2: Safe Static Fetcher & Form Extractor** — `website_intelligence/fetcher.py` (HTTPX, SSRF/DNS/redirect/size caps, 10 completeness statuses) + `website_intelligence/form_extractor.py` (BeautifulSoup4/lxml, all form/input/label/fieldset/select/button metadata, zero value collection). | Unit tests + controlled fixtures (malformed, oversized, redirect-to-private, DNS failure). |
| **Stage 3** | **Phase 3 & 4: Sensitive Field Classifier & Destination Analyzer** — `website_intelligence/field_classifier.py` (13 categories, contextual confidence & evidence) + `website_intelligence/destination_analyzer.py` (PSL-aware registrable domain, 7 destination classes, lookalike & provider detection). | Unit tests for contextual disambiguation (`code` vs `verification_code`), PSL ccTLDs, cross-origin forms. |
| **Stage 4** | **Phase 8, 9, 10 & 11: Context, Brand Impersonation, Evidence Engine & API Contract** — `website_intelligence/context_analyzer.py`, `brand_analyzer.py`, `evidence_engine.py`, `schemas.py` (Pydantic v1.0 contract, aligned with `detectionEngine.ts` severity/floor rules, shadow ML kept `production_active: false`). | Unit tests + 20 synthetic HTML fixtures + `ml/tests` & `npm test` regression check. |
| **Stage 5** | **Phase 12 & 13: Dashboard Integration & Privacy Hardening** — Extend `WebsiteInspector.tsx` with Sections A–I (Information Requested, Expandable Forms, Destination Analysis, Iframes, JS/Dynamic, Findings, Coverage, Plain-Language Final Explanation), XSS-safe rendering, local inspector endpoint integration, and privacy/redaction tests. | `npm run build:dashboard`, React/UI tests, XSS & no-secret-leakage checks. |
| **Stage 6** | **Phase 5: Playwright Dynamic Inspection** — `website_intelligence/dynamic_inspector.py` (isolated browser context, downloads disabled, `page.route` SSRF/private-IP blocking, timeouts/resource caps, no form submission, fallback to static). | Dynamic form fixture tests, SSRF browser isolation tests, CAPTCHA/auth boundary tests. |
| **Stage 7** | **Phase 6 & 7: Iframe & Static JS Analysis** — `website_intelligence/iframe_analyzer.py` (Google/Microsoft/Typeform/Jotform recognition, `CROSS_ORIGIN_CONTENT_NOT_INSPECTED`) + `website_intelligence/js_analyzer.py` (static script/fetch/XHR/redirect analysis without execution). | Cross-origin iframe, Google Form (benign vs credential), and JS-generated form tests. |
| **Stage 8** | **Phase 16: Controlled Linked-Page Inspection (Optional, Disabled by Default)** — `website_intelligence/linked_page_inspector.py` (same-site only, max depth/count, SSRF revalidation, explicit provenance). | Bounded crawl unit & security tests. |
| **Stage 9** | **Phase 14 & 15: Full Security, Performance & Regression Validation** — Latency/memory benchmarks, bounded concurrency, rate limiting, full `pytest` + `npm test` + `git diff --check`. | Zero regressions across all 455 Node tests + Python suite. |
| **Stage 10** | **Phase 17: Documentation & Local Mentor Demo** — All 9 required Markdown reports (`WEBSITE_INTELLIGENCE_IMPLEMENTATION_REPORT.md`, `FORM_EXTRACTION_SCHEMA.md`, `SENSITIVE_FIELD_CLASSIFICATION.md`, `FORM_DESTINATION_ANALYSIS.md`, `WEBSITE_INSPECTION_SECURITY_REPORT.md`, `WEBSITE_INTELLIGENCE_TEST_REPORT.md`, `WEBSITE_INTELLIGENCE_API_CONTRACT.md`, `WEBSITE_INTELLIGENCE_MENTOR_DEMO_GUIDE.md`) + 8 live local demo scenarios. | End-to-end local mentor demo verified. |

---

*End of Phase 0 Audit. Awaiting review and approval before beginning Stage 2 implementation.*
