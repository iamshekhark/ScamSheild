# Phase 10.9 — Partial Inspection Verdict Consistency Audit

## Confirmation of Read-Only Scope
**No code, deployment, configuration, secret, threshold, model, or database changes were made.** Hosted `inspect-website` remains v17 (`ACTIVE`, `verify_jwt: true`).

## 1. Exact Pipeline Execution Order (`supabase/functions/inspect-website/index.ts` & `WebsiteInspector.tsx`)
1. **HTTP Response Metadata Collection (`safeFetchWithRedirects`, lines 209–289):** Validates initial and redirect targets (`assertSafeTarget`), fetches with `redirect: "manual"`, `credentials: "omit"`, `MAX_REDIRECTS = 5`, `FETCH_TIMEOUT_MS = 8000`, collecting `finalUrl`, `status`, `contentType`, and `redirects`.
2. **Truncation Determination (`readBodyWithCapWithStatus`, lines 176–224):** Reads up to `MAX_BODY_BYTES` (`524,288` bytes) and sets `truncated = true` if additional body bytes remain beyond the cap.
3. **Risk Score Calculation (`lines 741–846`):** Runs `analyzeUrlIntelligence`, `parseUntrustedHtml`, `analyzeTextAndEmailIntelligence`, `threat_intelligence` lookup (initial + final domain), `calculateDeterministicScore`, `callGeminiAnalysis`, and `combineHybridScore` → `hybrid.finalScore`.
4. **Completeness Assessment (`assessInspectionCompleteness`, lines 379–580):** Evaluates `fetchError` (`failed`), challenge/interstitial (`incomplete`), HTTP `401/403/429/>=500` (`incomplete`), `bodyText.length < 40` (`incomplete`), `bodyTruncated` (`partial`), `bodyText.length < 200` (`partial`), or `complete`.
5. **Final Verdict Assignment (`lines 859–865`):**
   - `let verdict = mapScoreToVerdict(hybrid.finalScore)` (`<= 19` → `"SAFE SIGNALS DETECTED"`).
   - Overrides `verdict = "UNVERIFIED_INCOMPLETE"` only when `hybrid.finalScore <= 20` AND (`completeness.state === "incomplete"` || `completeness.state === "failed"` || `completeness.response_truncated`).
6. **Dashboard Rendering (`WebsiteInspector.tsx`):**
   - Renders `verdictColor(verdict)` (`"SAFE SIGNALS DETECTED"` → green `#10b981`; `"UNVERIFIED_INCOMPLETE"` → amber `#f59e0b`).
   - Renders `Inspection Completeness` card (`PARTIAL`, `COMPLETE (STATIC HTML)`, etc.), `Dynamic browser content not inspected`, and the amber `Inspection Completeness Notice` banner whenever `inspection_completeness !== "complete"` or `response_truncated`.

## 2. Policy Consistency Finding (`POLICY_INCONSISTENCY_FOUND`)
- **Confirmed Inconsistency:** When `40 <= bodyText.length < 200` and `response_truncated === false` (observed live on hosted v17 with `https://example.com`), `assessInspectionCompleteness` returns `inspection_completeness = "partial"` and `static_html_analysis_complete = false`, **yet** the verdict gate (`lines 860–865`) does not trigger because `state === "partial"` and `response_truncated === false`.
- **User Impact:** The dashboard renders a **green `#10b981` `SAFE SIGNALS DETECTED` badge** alongside `PARTIAL` and `static_html_analysis_complete: false`. A thin JS-rendered page with 50–199 characters of boilerplate text (e.g., `"Loading account... Enable JavaScript"`) would receive `SAFE SIGNALS DETECTED` in green even though static HTML analysis was marked incomplete (`false`) and dynamic DOM was not inspected.
- **High-Risk Preservation:** Threat findings and scores `> 20` are properly preserved in all states (`LOW RISK` / `SUSPICIOUS` / `HIGH RISK` / `CRITICAL RISK` are never downgraded to `UNVERIFIED_INCOMPLETE`).

## 3. Policy Recommendation (Not Implemented)
1. **Cause-Aware Gating for `partial`:**
   - Do not treat all `partial` responses identically:
     - **Truncated (`response_truncated: true`) or JS-stub `partial` (has external `<script src=...>` / SPA markers with `< 200` chars):** Gate low-score (`<= 20`) verdicts to `UNVERIFIED_INCOMPLETE` (amber `#f59e0b`), never green `SAFE SIGNALS DETECTED`.
     - **Fully fetched short static HTML (`response_fetch_complete: true`, `!response_truncated`, no SPA/script-loader markers, `40 <= bodyText.length < 200`, e.g., `example.com`):** Either treat static HTML parsing as `static_html_analysis_complete: true` (while keeping `dynamic_content_inspected: false`) OR render a neutral/cautionary non-green verdict/sub-label so `static_html_analysis_complete: false` never coexists with a green `SAFE SIGNALS DETECTED` badge.
2. **Preserve Scores & Findings:** Keep `hybrid.finalScore` and all `sections` findings untouched regardless of completeness gating.
3. **Usability Tradeoff:** Gating *all* `< 200`-char pages unconditionally to `UNVERIFIED_INCOMPLETE` would mark legitimate minimal static pages like `example.com` as `UNVERIFIED_INCOMPLETE`; cause-aware distinction avoids unnecessary false alarms on minimal static pages while closing the thin-JS-stub gap.

## Final Status
`POLICY_INCONSISTENCY_FOUND`
