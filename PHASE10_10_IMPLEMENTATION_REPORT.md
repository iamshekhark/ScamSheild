# Phase 10.10 — Local-Only Implementation Report

## Confirmation of Local-Only Scope
- **No Supabase Edge Function was deployed.** Hosted `inspect-website` on `twrdubnndhgbqlaeeabl` was verified read-only to remain `version: 17`, `ACTIVE`, `verify_jwt: true` (`ezbr_sha256: 10fecc1da1a047243f803dd50a5ee175b7cf4d974c8ecf438205f5100905be3c`).
- **No secrets, environment files, migrations, database schemas, RLS, thresholds, or ML models were modified.**

## Root Cause
In `supabase/functions/inspect-website/index.ts`, when a non-truncated response had `40 <= bodyText.length < 200`, `assessInspectionCompleteness` returned `state: "partial"` and `static_html_analysis_complete: false`, while the verdict gate only checked `completeness.state === "incomplete" || completeness.state === "failed" || completeness.response_truncated`. As a result, low-risk `partial` inspections (`hybrid.finalScore <= 20`) fell through to `SAFE SIGNALS DETECTED` (green `#10b981` in `WebsiteInspector.tsx`).

## Files Changed
- `supabase/functions/inspect-website/index.ts`
- `tests/phase10_10_partial_verdict_fix.test.js` (new regression test suite)

## Git Diff Summary (`supabase/functions/inspect-website/index.ts` + `WebsiteInspector.tsx` + `_shared/cors.ts`)
- `dashboard/src/components/WebsiteInspector.tsx`: `148 insertions(+), ...` (from Phase 10.5; no edits needed in Phase 10.10 as `UNVERIFIED_INCOMPLETE` amber `#f59e0b` badge, non-safety banner, and dynamic-content disclosure were already present)
- `supabase/functions/_shared/cors.ts`: `17 insertions(+), ...` (unchanged in Phase 10.10)
- `supabase/functions/inspect-website/index.ts`: `200 insertions(+), ...` (`+15/-4` lines in Phase 10.10)

## Verdict Policy Implemented
1. **Cause-Aware `partial` Reason (`assessInspectionCompleteness`):**
   - For `40 <= bodyText.length < 200` and `!bodyTruncated`, distinguishes external script-loader / SPA shell indicators (`#root`, `#app`, `#react-root`, `#__next`, `data-reactroot`, `__next_data__`, `ng-version`, `<script src=...>`) from general short static content.
2. **Low-Risk Completeness Gate (`hybrid.finalScore <= 20`):**
   - Overrides `verdict` to `"UNVERIFIED_INCOMPLETE"` whenever `completeness.state` is `"incomplete"`, `"failed"`, or `"partial"`, `completeness.response_truncated` is `true`, or `!completeness.static_html_analysis_complete`.
3. **High-Risk & Score Preservation:**
   - When `hybrid.finalScore > 20`, original risk scores, deterministic/threat-intel findings, and high-risk verdicts (`LOW RISK` / `SUSPICIOUS` / `HIGH RISK` / `CRITICAL RISK`) are preserved untouched.

## Before vs. After Behavior
| Scenario (`risk_score <= 20`) | Before (v17) | After (Phase 10.10 Local) |
|---|---|---|
| Complete static HTML (`>= 200` chars, `!truncated`) | `SAFE SIGNALS DETECTED` | `SAFE SIGNALS DETECTED` |
| Short static HTML (`40 <= len < 200`, `partial`, `static_html_analysis_complete=false`) | `SAFE SIGNALS DETECTED` (green) | `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`) |
| Script-loader / SPA `partial` (`40 <= len < 200`) | `SAFE SIGNALS DETECTED` (green) | `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`) |
| Truncated HTML (`> 512 KB`) / CAPTCHA / HTTP 4xx-5xx / Failed | `UNVERIFIED_INCOMPLETE` | `UNVERIFIED_INCOMPLETE` |
| Partial inspection with `risk_score > 20` | High-risk verdict preserved | High-risk verdict preserved |

## Remaining Limitations
- Hosted `inspect-website` is still v17 until deployment is explicitly approved.
- Node.js tests validate the extracted verdict/completeness logic and source contract; live Deno Edge runtime execution requires deployment (or local Deno runtime).

## Final Status
`FIXED_AND_TESTED_LOCALLY`
