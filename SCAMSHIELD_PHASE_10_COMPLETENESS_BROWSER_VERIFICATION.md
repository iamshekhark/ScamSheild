# ScamShield Phase 10 — Post-Fix Browser Verification Report

**Date:** 2026-12-08  
**Environment:** Local Dashboard (`http://localhost:5173/`) + Local Website Intelligence FastAPI Service (`http://127.0.0.1:8790`)  
**Scope:** Read-only verification. No source code, Supabase Edge Functions, database schemas, or production configurations were modified.

---

## 1. Summary of Test Cases (1–10)

| # | Test Case | Observed Result | Status |
|---|---|---|---|
| 1 | Inspect `https://www.irctc.co.in/nget/train-search` | HTTP 200; title `IRCTC – Official Indian Railway Catering & Tourism Corporation Portal`; rendered cleanly in `WebsiteInspector`. | PASS |
| 2 | Static HTML and overall inspection statuses appear separately | Inspection Completeness card rendered `OVERALL: PARTIAL` and `Static HTML: COMPLETE` separately. API returned `static_html_status: "COMPLETE"` and `overall_inspection_status: "PARTIAL"`. | PASS |
| 3 | Threat intelligence shown as `NOT_INSPECTED` / `NOT_CHECKED` when unavailable | API returned `threat_intelligence.status: "not_checked"` and `dimension_statuses.threat_intelligence: "NOT_INSPECTED"`. UI `Checks Completed vs. Not Inspected` rendered `Static URL and threat-intelligence checks: Not inspected`. | PASS |
| 4 | Dynamic JavaScript shown as `UNAVAILABLE` when Playwright is missing | With `include_dynamic: true`, API returned `dimension_statuses.dynamic_javascript: "UNAVAILABLE"` and limitation `"Playwright browser runtime is not installed; fell back to static HTML inspection."` UI rendered `Dynamic JavaScript-rendered content: Not inspected` (see §5 Limitations). | PASS (API) / Noted in UI |
| 5 | Form and field summaries explicitly mention inspected static HTML scope | UI & API both rendered: `"No sensitive fields were observed in the inspected static HTML; JavaScript-rendered fields and forms may not have been observed."` and `"No HTML <form> elements were observed in the inspected static HTML; JavaScript-rendered forms were not inspected."` | PASS |
| 6 | `0/100` disclaimer appears | UI rendered: `"0/100 means no risk indicators were scored within the inspected scope. It does not certify the website as legitimate or harmless."` | PASS |
| 7 | Controlled local phishing fixture (password + OTP + suspicious destination) | Verified via `inspect_html_snapshot()` against `https://login-check.example.com/` with form action `https://g00gle-verify.xyz/steal`, `password` + `otp` inputs, and Google title impersonation (never submitted any form or entered real credentials). | PASS |
| 8 | Existing deterministic score and verdict unchanged | IRCTC: `0/100` (`SAFE SIGNALS DETECTED`). Controlled phishing fixture: `100/100` (`CRITICAL RISK`) with `BRAND_IMPERSONATION_SUSPECTED`, `CROSS_ORIGIN_CREDENTIAL_SUBMISSION`, `OTP_COLLECTION_FORM`, `PASSWORD_COLLECTION_FORM`, `SUSPICIOUS_EXTERNAL_FORM_ACTION`. | PASS |
| 9 | Desktop (`1280x800`) and mobile (`390x844`) layouts | Desktop (`1280x800`) and mobile (`390x844`) rendered cleanly with zero horizontal overflow (`html`/`body`/`main` width `375.2px <= 390px`, `overflowCandidates: []`, horizontal wheel scroll delta `0`). | PASS |
| 10 | Browser console errors, failed requests, and API response consistency | `0` browser console errors; `0` failed requests among the 20 captured `http://localhost:5173/` requests (all HTTP 200). | PASS |

---

## 2. Exact API Statuses Observed (`POST http://127.0.0.1:8790/v1/inspect`)

### Case A — `https://www.irctc.co.in/nget/train-search` (`include_dynamic: true`)
- `website.hostname`: `"www.irctc.co.in"`, `website.registrable_domain`: `"irctc.co.in"`, `website.http_status`: `200`, `website.redirects`: `[]`
- `inspection.inspection_completeness`: `"COMPLETE_STATIC"`
- `inspection.static_html_status`: `"COMPLETE"`
- `inspection.overall_inspection_status`: `"PARTIAL"`
- `inspection.dimension_statuses`:
  - `website_reachability`: `"COMPLETED"`
  - `redirect_handling`: `"COMPLETED"`
  - `static_html_analysis`: `"COMPLETED"`
  - `forms_and_destinations`: `"COMPLETED"`
  - `threat_intelligence`: `"NOT_INSPECTED"`
  - `dynamic_javascript`: `"UNAVAILABLE"`
- `threat_intelligence.status`: `"not_checked"`
- `risk`: `score: 0`, `verdict: "SAFE SIGNALS DETECTED"`

### Case B — Controlled Phishing Fixture (`https://login-check.example.com/` → `https://g00gle-verify.xyz/steal`)
- `risk.score`: `100`, `risk.verdict`: `"CRITICAL RISK"`
- `risk.deterministic_rule_ids`: `["BRAND_IMPERSONATION_SUSPECTED", "CROSS_ORIGIN_CREDENTIAL_SUBMISSION", "OTP_COLLECTION_FORM", "PASSWORD_COLLECTION_FORM", "SUSPICIOUS_EXTERNAL_FORM_ACTION"]`
- `plain_language_summary.what_website_asks`: `"This website requests: Otp, Password."`
- `plain_language_summary.where_info_sent`: `"Observed form submission destinations: form_0 → g00gle-verify.xyz (SUSPICIOUS_EXTERNAL_DESTINATION)."`

---

## 3. Evidence & Host-Verified Artifacts
- **Host-Verified Visited Origin:** `http://localhost:5173` (`blocked_origins: none`)
- **Host-Verified Screenshot (Mobile `390x844` final state):** [final_step_14.png](file:///C:/Users/shekh/.gemini/antigravity/brain/a97b1fe3-d367-4938-80fb-5b91caa5cff8/browser_evidence/4355b25e-5e7f-41be-b44a-91912d19e4c4/final_step_14.png)

---

## 4. Observed UI vs. API Nuances & Limitations
1. **UI Coverage Table Granularity:** While the Inspection Completeness card clearly separates `OVERALL: PARTIAL` and `Static HTML: COMPLETE`, the legacy `buildInspectionCoverageBreakdown()` helper still derives `Static HTML analysis: Partial` whenever `report.inspection_completeness === "partial"` and `Dynamic JavaScript-rendered content: Not inspected` whenever `dynamic_content_inspected === false` (rather than reading `dimension_statuses.dynamic_javascript === "UNAVAILABLE"`).
2. **Playwright Runtime:** `playwright` is not installed in the local Python environment, so dynamic JS rendering fell back to static HTML and accurately reported `dynamic_javascript: "UNAVAILABLE"`.
3. **Threat Intelligence:** Local FastAPI service has no live `threat_intel_lookup` configured, so `threat_intelligence.status` is accurately `"not_checked"` (`NOT_INSPECTED`).
