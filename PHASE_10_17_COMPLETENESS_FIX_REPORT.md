# Phase 10.17 — Website Inspection Completeness Fix Report

## 1. Root Cause
1. In `supabase/functions/inspect-website/index.ts`, any non-truncated static HTML response with `40 <= bodyText.length < 200` was unconditionally classified as `state: "partial"` and `static_html_analysis_complete: false` — even when the entire static HTML document was fetched (`response_fetch_complete: true`) and contained **no** SPA/script-loader markers. Under the Phase 10.10 rule (`!static_html_analysis_complete` → `UNVERIFIED_INCOMPLETE`), legitimate minimal static pages were unnecessarily marked `UNVERIFIED_INCOMPLETE`.
2. `threat_intelligence` queries did not track or return `threat_intel_status` (`checked_no_match` vs. `matched_threat` vs. `unavailable`), leaving the UI unable to distinguish a clean no-match check from an unavailable service.

## 2. Files Modified (Local Only)
- `supabase/functions/inspect-website/index.ts`
- `dashboard/src/components/WebsiteInspector.tsx`
- `tests/phase10_17_completeness_semantics.test.js` (new 10-case regression test suite)

## 3. Exact Behavior Changes
1. **`assessInspectionCompleteness` (`supabase/functions/inspect-website/index.ts`):**
   - For `40 <= bodyText.length < 200` and `!bodyTruncated`:
     - If `hasSpaOrScriptLoader` (`#root`, `#app`, `#react-root`, `#__next`, `data-reactroot`, `__next_data__`, `ng-version`, `<script src=...>`): returns `state: "partial"`, `static_html_analysis_complete: false`, `dynamic_content_inspected: false`.
     - If `!hasSpaOrScriptLoader` (complete minimal static HTML): returns `state: "complete"`, `response_fetch_complete: true`, `static_html_analysis_complete: true`, `dynamic_content_inspected: false`.
   - Absence of dynamic JS inspection (`dynamic_content_inspected: false`) is reported separately and no longer invalidates completed static inspection.
   - Truncated responses (`> 512 KB`), DNS/fetch failures, HTTP `401/403/429/5xx`, challenges, and `< 40`-char responses remain `partial`/`incomplete`/`failed` (`UNVERIFIED_INCOMPLETE` when `risk_score <= 20`).
2. **Threat-Intelligence Status (`supabase/functions/inspect-website/index.ts`):**
   - Tracks `threat_intel_status`: `"checked_no_match"` | `"matched_threat"` | `"unavailable"`.
   - Returns `threat_intel_status` in the JSON response.
   - If `threat_intel_status === "unavailable"` and `hybrid.finalScore <= 20`, preserves `UNVERIFIED_INCOMPLETE`. A `"checked_no_match"` result does not block `SAFE SIGNALS DETECTED`.
3. **Dashboard Coverage Display (`dashboard/src/components/WebsiteInspector.tsx`):**
   - Added `threat_intel_status` to `WebsiteInspectionReport` and added `"Unavailable"` and `"No known threat match"` to `CoverageCheckStatus`.
   - Displays `"Completed"` (`matched_threat`), `"No known threat match"` (`checked_no_match`), `"Unavailable"` (`unavailable`), `"Not inspected"` (failed), or `"Not confirmed"` (legacy v18 fallback).

## 4. Before / After Test & Verification Results
- **Node.js Suites (12 files including `tests/phase10_17_completeness_semantics.test.js`):** **47/47 passed, 0 failed, 0 skipped** (`731.6267ms`) — vs. 43/43 in Phase 10.15.
- **Python Suites (5 files):** **16/16 passed, 0 failed, 0 skipped** (`0.268s`).
- **Dashboard Build (`npm --prefix dashboard run build`):** Passed (`tsc && vite build`, `143 modules transformed`, `2.40s`).
- **`git diff --check`:** Passed (exit code `0`).
- **Live Browser Verification (`http://localhost:5173/`, `1280x800` desktop & `390x844` mobile):**
  - `0` console errors, `0` failed network requests (`0/34`).
  - Zero horizontal overflow on both `Website Inspector` and `Dashboard Overview` at `390x844` and `1280x800`.
  - Note: Because hosted `inspect-website` remains v18 (not deployed), live browser requests to `https://example.com` still hit v18 and display `UNVERIFIED_INCOMPLETE` / `Not confirmed` as expected.

## 5. Security Regression & Hosted v18 Confirmation
- SSRF, DNS fail-closed/rebinding checks, redirect limits, 512 KB body cap, `verify_jwt: true`, `corsFor(req)`, and threat detection/scoring rules remain untouched.
- **Hosted `inspect-website` v18 Unchanged:** Confirmed via `npx supabase functions list --remote=twrdubnndhgbqlaeeabl` (`version: 18`, `ACTIVE`, `verify_jwt: true`, `ezbr_sha256: 28123c182c81b6cfe68bad2b3e70ca31bf4af086b79ec4cb5ff2894122e3076e`).

## 6. Remaining Limitations
- Backend Phase 10.17 changes in `supabase/functions/inspect-website/index.ts` are local-only until explicitly approved for deployment; live cloud behavior remains v18.
- `tests/phase10_17_completeness_semantics.test.js` validates extracted Node.js runtime replicas + source assertions rather than executing Deno directly.

## Final Status
`LOCAL_FIX_VALIDATED`
