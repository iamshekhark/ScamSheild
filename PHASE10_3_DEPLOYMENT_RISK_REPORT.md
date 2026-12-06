# Phase 10.3 — Deployment Risk Report

## 1. Potential Breaking Changes
- **Low Risk:** Clients strictly switching on the previous 6 `InspectorVerdict` strings without a `default` branch would not recognize `"UNVERIFIED_INCOMPLETE"`. In this repository, `dashboard/src/components/WebsiteInspector.tsx` already handles `"UNVERIFIED_INCOMPLETE"` explicitly and has a `default` branch in `verdictColor`.

## 2. Performance Impact
- **Negligible:**
  - `parseUntrustedHtml` adds two regex meta-tag lookups and one `<noscript>` match on an already-buffered HTML string (`<= 512 KB` max body).
  - Redirect-destination threat-intel lookup adds at most 1 extra indexed `.eq("indicator_value", td).maybeSingle()` query against `threat_intelligence`, and only when `finalDomain !== urlIntel.normalizedDomain`.

## 3. Edge Function Runtime Compatibility
- Uses standard Web/Deno APIs already present in `inspect-website/index.ts` (`deno.land/std@0.168.0/http/server.ts`, `@supabase/supabase-js@2`, `URL`, `RegExp`, `crypto.subtle`). No new external npm/Deno dependencies were added.

## 4. DNS & Redirect Handling Risks
- **Fail-Closed DNS:** If Deno's `Deno.resolveDns` encounters transient network/resolver errors on the Edge runtime, `assertSafeTarget` now fails closed instead of continuing. This is the intended security behavior (preventing SSRF bypass via DNS failure), but transient DNS outages will surface as `UNABLE TO INSPECT` rather than `SAFE`.
- **Redirect Loop / Limits:** `MAX_REDIRECTS = 5` and `FETCH_TIMEOUT_MS = 8000` are unchanged.

## 5. Secrets & Configuration Requirements
Inspected via `npx supabase secrets list --project-ref twrdubnndhgbqlaeeabl`:
- Required secrets (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_ANON_KEY`, `GEMINI_API_KEY`, `GEMINI_MODEL`) are **already configured**.
- No new secrets or threshold changes are required.
- **JWT Verification Flag:** Hosted `inspect-website` v15 has `verify_jwt: true`. Do **not** pass `--no-verify-jwt` during deployment.

## 6. Database Migration Requirements
- **None.** `npx supabase migration list --linked` shows all 10 migrations (`20261018000000`–`20261202000000`) are already applied on `twrdubnndhgbqlaeeabl`.
