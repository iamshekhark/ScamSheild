# Phase 10.4 — Authenticated Smoke Test Report

## Scope & Restrictions
- **Project:** `twrdubnndhgbqlaeeabl` (`inspect-website` v16, `ACTIVE`, `verify_jwt: true`)
- **Restrictions Honored:** No code deployed or modified, no migrations/secrets/thresholds changed, no production accounts created, no JWTs/cookies/credentials printed or requested.

## Live Hosted Gateway Verification (Executed)
Tested against `https://twrdubnndhgbqlaeeabl.supabase.co/functions/v1/inspect-website`:
- **Unauthenticated `POST` (`{"url":"https://example.com"}`):** Returned HTTP `401` — confirms `verify_jwt: true` is enforced and missing/invalid sessions cannot bypass JWT verification.
- **CORS Preflight (`OPTIONS`, `Origin: http://localhost:5173`):** Returned `HTTP/1.1 204 No Content` with `Access-Control-Allow-Origin: http://localhost:5173`.
- **CORS Preflight (`OPTIONS`, `Origin: https://evil.example`):** Returned `HTTP/1.1 403 Forbidden`.

## Authenticated UI Smoke Scenarios (1–7)
| # | Scenario | Live Authenticated UI Status | Local Fixture Status | Notes |
|---|----------|------------------------------|----------------------|-------|
| 1 | `https://example.com` — legitimate baseline | **NOT RUN (Blocked: no active logged-in browser session/JWT in this environment)** | **PASS** (`tests/phase10_2_integration_validation.test.js`) | Requires user's logged-in Dashboard session |
| 2 | Controlled JavaScript-only SPA fixture | **NOT RUN (Blocked: no active logged-in browser session/JWT)** | **PASS** (`UNVERIFIED_INCOMPLETE`) | Verified locally in Node.js suite |
| 3 | Controlled CAPTCHA/challenge fixture | **NOT RUN (Blocked: no active logged-in browser session/JWT)** | **PASS** (`UNVERIFIED_INCOMPLETE`) | Verified locally in Node.js suite |
| 4 | Controlled redirect to legitimate destination | **NOT RUN (Blocked: no active logged-in browser session/JWT)** | **PASS** | Verified locally in Node.js suite |
| 5 | Controlled redirect to malicious test destination | **NOT RUN (Blocked: no active logged-in browser session/JWT)** | **PASS** (`KNOWN_THREAT_INTEL`) | Verified locally in Node.js suite |
| 6 | Controlled inspection timeout fixture | **NOT RUN (Blocked: no active logged-in browser session/JWT)** | **PASS** (`UNABLE TO INSPECT` / `UNVERIFIED_INCOMPLETE`) | Verified locally in Node.js suite |
| 7 | Controlled HTTP 403 response fixture | **NOT RUN (Blocked: no active logged-in browser session/JWT)** | **PASS** (`UNVERIFIED_INCOMPLETE`) | Verified locally in Node.js suite |

## How to Complete Live Authenticated Smoke Verification
From your logged-in ScamShield Dashboard (`Website Inspector` tab), submit `https://example.com` and verify:
1. Request returns HTTP `200` without printing/exposing credentials.
2. Risk score (`0/100`) remains distinct from detection confidence.
3. Any incomplete/challenged URL renders `UNVERIFIED_INCOMPLETE` with amber `#f59e0b`, never green `SAFE SIGNALS DETECTED`.
