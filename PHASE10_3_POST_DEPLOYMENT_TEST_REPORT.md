# Phase 10.3 — Post-Deployment Test Report

## 1. Live Hosted Gateway / CORS / JWT Checks (Executed)
Tested directly against `https://twrdubnndhgbqlaeeabl.supabase.co/functions/v1/inspect-website`:
- **CORS Preflight (`OPTIONS`, `Origin: http://localhost:5173`):**
  - Returned `HTTP/1.1 204 No Content`
  - `Access-Control-Allow-Origin: http://localhost:5173`
  - `x-served-by: supabase-edge-runtime`, `x-sb-edge-region: ap-south-1`, `sb-project-ref: twrdubnndhgbqlaeeabl`
- **Unauthenticated `POST` (`{"url":"https://example.com"}` without JWT):**
  - Returned HTTP `401` — confirms `verify_jwt: true` is actively enforced.

## 2. Authenticated 10-Scenario Live Matrix Status
| # | Scenario | Status | Notes |
|---|----------|--------|-------|
| 1 | Fully inspected legitimate website | **NOT TESTED LIVE** (Locally tested: PASS) | Blocked on live endpoint by absence of a test user JWT (no production user accounts created/mutated). Verified locally in `tests/phase10_2_integration_validation.test.js`. |
| 2 | Controlled malicious website fixture | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |
| 3 | CAPTCHA / incomplete inspection | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |
| 4 | Cloudflare challenge | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |
| 5 | JavaScript-only SPA shell | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |
| 6 | DNS resolution failure | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |
| 7 | Redirect to legitimate destination | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |
| 8 | Redirect to malicious destination | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |
| 9 | Redirect to blocked private address | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |
| 10 | Inspection timeout | **NOT TESTED LIVE** (Locally tested: PASS) | Same as above. |

## 3. Dashboard Compatibility
- **Locally Tested:** `npm --prefix dashboard run build` passed (`143 modules transformed`, `1.96s`); `WebsiteInspector.tsx` handles `UNVERIFIED_INCOMPLETE` with `#f59e0b` amber badge and notice banner.
- **Live Authenticated UI Run:** Ready for user verification in the dashboard Website Inspector with an authenticated session.
