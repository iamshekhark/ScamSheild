# Phase 10.3 — Production Compatibility Report

## 1. Dashboard Compatibility (`dashboard/src/components/WebsiteInspector.tsx`)
- `WebsiteInspector.tsx` already defines `"UNVERIFIED_INCOMPLETE"` in `InspectorVerdict` and handles it in `verdictColor(verdict)` (`case "UNVERIFIED_INCOMPLETE": return "#f59e0b"`).
- `WebsiteInspectionReport` already includes all response fields returned by `inspect-website/index.ts`:
  - `status`, `verdict`, `risk_score`, `detection_confidence`, `model_probability`, `confidence_calibration_status`, `confidence_level`, `confidence_score`
  - `inspection_completeness`, `completeness_reason`, `challenge_detected`, `challenge_type`, `cross_domain_redirect`
  - `verification_status`, `ground_truth_status`, `inspected_at`, `url`, `final_url`, `website_name`, `domain_info`, `redirects`, `sections`, `note`, `error`.
- **Fallback Safety:** Even if an older dashboard instance without the Phase 10.1 edit receives `verdict: "UNVERIFIED_INCOMPLETE"`, a standard `switch` with `default: return "#64748b"` avoids green `SAFE SIGNALS DETECTED` styling, though deploying the updated dashboard build ensures the `#f59e0b` amber badge and incomplete-inspection notice banner are displayed.

## 2. Verdict Categories
All existing verdict categories remain unchanged:
- `"SAFE SIGNALS DETECTED"`
- `"LOW RISK"`
- `"SUSPICIOUS"`
- `"HIGH RISK"`
- `"CRITICAL RISK"`
- `"UNABLE TO INSPECT"`
Added verdict:
- `"UNVERIFIED_INCOMPLETE"` (returned only when `completeness.state` is `"incomplete"` or `"failed"` and `hybrid.finalScore <= 20`).

## 3. URL-Only Behavior
- `inspect-website/index.ts` is a live website inspection endpoint; when DOM text is unavailable/insufficient (`< 40` chars) or blocked by a challenge, it returns `UNVERIFIED_INCOMPLETE` while preserving `risk_score: hybrid.finalScore`.
- Chrome extension URL-only scanning (`extension/rules.js` / `ScamEngine.scanUrl`) does not call `inspect-website` and is completely unaffected.

## 4. Error Response, Threat Intel, Auth & CORS Behavior
- **Authentication:** Requires `Authorization: Bearer <token>` header; validates user via `supabase.auth.getUser(token)` and returns `401` on missing/invalid/expired token. Hosted function has `verify_jwt: true`, which must be preserved on deploy.
- **CORS:** Uses `handleCors(req)` and `corsHeaders` (`Access-Control-Allow-Origin: *`, `Access-Control-Allow-Headers: authorization, x-client-info, apikey, content-type, x-extension-device-token`, `Access-Control-Allow-Methods: POST, GET, OPTIONS, DELETE, PUT`) from `supabase/functions/_shared/cors.ts`.
- **Input Validation & Error Handling:** Empty URL returns `400`; fetch/DNS/SSRF errors are handled in `safeFetchWithRedirects` and shadow-logged safely without crashing or returning `SAFE SIGNALS DETECTED`.
- **Threat-Intelligence Evidence Structure:** `FindingDetail` objects in `sections.url_domain` retain the exact structure (`what`, `why_it_matters`, `evidence`, `source`, `confidence`, `recommended_action`, `severity`), now checking both `urlIntel.normalizedDomain` and redirect `finalDomain`.
