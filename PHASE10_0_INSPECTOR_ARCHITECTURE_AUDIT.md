# ScamShield Phase 10.0 — Website Inspector Architecture Audit

**Audit Mode:** Strictly Read-Only

## 1. End-to-End Trace
`WebsiteInspector.tsx` (`invokeEdgeFunction("inspect-website")`) → `supabase/functions/inspect-website/index.ts` → `assertSafeTarget` + `safeFetchWithRedirects` (manual redirects up to 5 hops, 8s timeout, 512 KB cap) → `parseUntrustedHtml` (regex-based HTML/meta/form/UPI extraction) → `_shared/detectionEngine.ts` (`analyzeUrlIntelligence`, `analyzeTextAndEmailIntelligence`, `calculateDeterministicScore`, `combineHybridScore`) + `threat_intelligence` DB lookup + optional `callGeminiAnalysis` → `mapScoreToVerdict` + `assessInspectionCompleteness` → non-blocking shadow bridge/telemetry → `WebsiteInspector.tsx` report cards.

## 2. Critical Bugs & Weaknesses Identified
1. **P0 — Incomplete Inspection Can Return `SAFE SIGNALS DETECTED` (`inspect-website/index.ts:749-760, 1005`):**
   - `verdict = mapScoreToVerdict(hybrid.finalScore)` is computed before `assessInspectionCompleteness(...)` and is never overridden when `completeness.state === "incomplete"`. A CAPTCHA, Cloudflare challenge, HTTP 401/403/429/5xx, or empty JS SPA shell with `finalScore = 0` returns `verdict: "SAFE SIGNALS DETECTED"`.
2. **P0 — `evidence_fusion.py` Marks Non-PaaS Uninspected URLs `SAFE`:**
   - When `dom_inspected === false` on a non-PaaS domain with `model_prob < 0.15`, `completeness` becomes `"partial"` and `final_verdict` returns `"SAFE"` (`4/5` incomplete cases in controlled testing).
3. **P1 — DNS Resolution Error Swallowed (`inspect-website/index.ts:162-167`) & Threat-Intel Initial-Domain Only (`730-744`):**
   - `assertSafeTarget` swallows non-`"Blocked DNS"` errors from `resolveAndValidateDns`, allowing `fetch()` to re-resolve DNS; HTTPS cannot pin socket IP; `threat_intelligence` queries only `urlIntel.normalizedDomain` (pre-redirect domain), missing malicious redirect destinations (`fetched.finalUrl`).
4. **P1 — Broken Verification Test (`tests/phase5_10_verification.test.js:54`):**
   - `5.10-01 & 02` fails (`16/17` pass) because `WebsiteInspector.tsx` was updated to `"Analysis performed using deterministic security rules."` instead of `/Unavailable \(Fallback\)/`.
5. **P2 — Regex HTML Extraction Gaps (`parseUntrustedHtml`):** Misses `<meta http-equiv="refresh">` destination URLs, unquoted `action=` attributes, and `<button formaction=...>`.
6. **P2 — CORS Wildcard on `POST` Responses (`inspect-website/index.ts:1040`):** Returns `corsHeaders` (`*`) instead of `corsFor(req)` on `200` responses.
