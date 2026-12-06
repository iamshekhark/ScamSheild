# Phase 10.4A — Findings, Gaps & Proposed Fix

## Confirmed Issues

### 1. Body-Cap Truncation Blind Spot (`COMPLETENESS_SEMANTICS_ISSUE`) — Severity: **High**
- **Location:** `supabase/functions/inspect-website/index.ts` (`readBodyWithCap`, lines 176–207; `assessInspectionCompleteness`, lines 379–514).
- **Finding:** `readBodyWithCap` stops at `MAX_BODY_BYTES` (`512 * 1024 = 524,288` bytes) without returning `truncated: true`. On `accounts.google.com` (~948 KB HTML), the `<form>` (byte `772,756`) and `<input type="password">` (byte `773,931`) are past the 512 KB cap and are silently omitted, yet `assessInspectionCompleteness` returns `state: "complete"`.
- **Minimal Proposed Fix:**
  1. Have `readBodyWithCap` return `{ text: string; truncated: boolean; bytesRead: number }`.
  2. Pass `bodyTruncated: fetched.truncated` into `assessInspectionCompleteness`: when `bodyTruncated` is `true` (and no threat was already confirmed), return `state: "partial"` (or `"incomplete"` if forms/body end were cut off) with reason `"HTML response exceeded 512 KB inspection cap and was truncated; form/DOM elements beyond the cap were not inspected."`
  3. Optionally raise `MAX_BODY_BYTES` modestly (e.g., `1024 * 1024` = 1 MB) or extract `<form>`/`<input>` signals across the increased cap while keeping strict memory bounds.

### 2. Login & Form Analysis Blind Spot on Truncated/Dynamic Pages (`LOGIN_ANALYSIS_GAP`) — Severity: **Medium**
- **Location:** `parseUntrustedHtml` (lines 292–365) and `sections.login_forms` (lines 953–967).
- **Finding:** `sections.login_forms` returns `[]` both when a page genuinely has no forms AND when forms were truncated past `MAX_BODY_BYTES` or rendered client-side.

## Reproduction Steps Performed (Read-Only)
1. Traced `supabase/functions/inspect-website/index.ts` lines 176–522 and 732–1065.
2. Issued read-only `GET` requests with `ScamShield-Website-Inspector/1.0` headers to `https://accounts.google.com/` (following 2 `302` redirects to `/v3/signin/identifier`).
3. Measured full response length (`948,723` bytes), `<form` offset (`772,756`), `<input type="password">` offset (`773,931`), and presence within the first `524,288` bytes (`false` for `<form>`, `<input>`, and `type="password"`).

## Final Status
`COMPLETENESS_SEMANTICS_ISSUE`
