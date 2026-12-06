# Phase 10.8B — Test Evidence

## Case A — Baseline (`https://example.com`)
- **Test ID:** `10.8B-A`
- **Target URL:** `https://example.com`
- **Reached Hosted v17:** Yes (authenticated Dashboard UI at `http://localhost:5173/` → `inspect-website` v17)
- **Evidence Source:** Hosted live
- **HTTP Status & Redirects:** `domain_info.http_status = 200`, `is_https = true`, `redirects = []`
- **Observed Response Metadata:**
  - `status`: `"completed"`
  - `verdict`: `"SAFE SIGNALS DETECTED"`
  - `risk_score`: `0`
  - `inspection_completeness`: `"partial"`
  - `completeness_reason`: `"HTTP response succeeded with limited readable content (< 200 characters); dynamic browser-rendered JS content was not inspected."`
  - `response_truncated`: `false`
  - `response_fetch_complete`: `true`
  - `static_html_analysis_complete`: `false`
  - `dynamic_content_inspected`: `false`
  - `sections.ai_analysis[0].what`: `"AI_UNAVAILABLE_FALLBACK"`
- **Expected vs. Actual:** UI rendered `PARTIAL`, `Dynamic browser content not inspected`, amber `Inspection Completeness Notice (partial)`, and non-observability disclosures in `Login and Form Analysis` and `Payment Analysis` (did not present partial inspection as complete static verification).
- **Result:** **PASS**

## Cases B, C, D, E — Public Synthetic Fixtures
- **Test IDs:** `10.8B-B`, `10.8B-C`, `10.8B-D`, `10.8B-E`
- **Reached Hosted v17:** No
- **Evidence Source:** Blocked
- **Reason:** No authorized, publicly reachable HTTPS synthetic fixture endpoints are deployed for >512 KB HTML (B), custom small static HTML (C), public HTTPS redirect chains (D), or synthetic CAPTCHA/4xx/5xx pages (E). Local `127.0.0.1` fixtures are intentionally unreachable/blocked by SSRF protection, which was not weakened.
- **Result:** **BLOCKED**

## Case F — Security Regression
- **Test ID:** `10.8B-F`
- **Reached Hosted v17:** Yes (`https://twrdubnndhgbqlaeeabl.supabase.co/functions/v1/inspect-website`)
- **Evidence Source:** Hosted live
- **Observed Results:**
  - Unauthenticated `POST` (`Origin: http://localhost:5173`): HTTP `401` (`verify_jwt: true` enforced).
  - Disallowed origin `OPTIONS` (`Origin: https://evil.example`): HTTP `403`, `Access-Control-Allow-Origin` absent (`null`).
  - Allowed origin `OPTIONS` (`Origin: http://localhost:5173`): HTTP `204`, `Access-Control-Allow-Origin: http://localhost:5173`.
  - No JWTs, cookies, passwords, or service-role keys were printed or persisted.
- **Result:** **PASS**
