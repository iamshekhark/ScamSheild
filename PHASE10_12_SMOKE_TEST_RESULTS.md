# Phase 10.12 — Smoke Test Results (`inspect-website` v18)

## 1. Authenticated Dashboard Smoke Test (`http://localhost:5173/`, `https://example.com`)
- **Environment:** `Cloud Active`, authenticated user session.
- **Target:** `https://example.com`
- **Observed UI:**
  - **Verdict Badge:** `UNVERIFIED_INCOMPLETE` (`background: rgb(245, 158, 11)` / `#f59e0b` amber, not green)
  - **Risk Score:** `0/100` (`Heuristic & rule severity score`)
  - **Inspection Completeness:** `PARTIAL`
  - **Dynamic-Content Disclosure:** `Dynamic browser content not inspected`
  - **Completeness Warning Banner:** `Inspection Completeness Notice (partial): HTTP response succeeded with limited readable content (< 200 characters) and external script-loader or SPA shell indicators; dynamic browser-rendered JS content was not inspected. Incomplete inspections are never treated as malicious solely due to missing content.`
  - **Non-Observability Disclosures (Sections C & D):** `No findings observed in the inspected static slice; because full/dynamic DOM was not inspected, this does not prove no login or payment elements exist.`
- **Observed Exported JSON:**
  - `verdict`: `"UNVERIFIED_INCOMPLETE"`
  - `risk_score`: `0`
  - `inspection_completeness`: `"partial"`
  - `response_truncated`: `false`
  - `response_fetch_complete`: `true`
  - `static_html_analysis_complete`: `false`
  - `dynamic_content_inspected`: `false`
  - `note`: `"Inspection incomplete; insufficient evidence is not proof of maliciousness or safety."`

## 2. Live CORS & Auth Regression Checks (`twrdubnndhgbqlaeeabl`)
- **Unauthenticated `POST` (`Origin: http://localhost:5173`):** HTTP `401` (`verify_jwt: true` enforced).
- **Allowed `OPTIONS` (`Origin: http://localhost:5173`):** HTTP `204`, `Access-Control-Allow-Origin: http://localhost:5173`.
- **Disallowed `OPTIONS` (`Origin: https://evil.example`):** HTTP `403`, `Access-Control-Allow-Origin` absent (`null`).
- **Credential Hygiene:** Zero JWTs, cookies, or credentials were exposed.

## Final Status
`DEPLOYED_AND_SMOKE_TESTED`
