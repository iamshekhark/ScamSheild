# Phase 10.8 — Security Regression Report

## Live Hosted Security Checks (v17 on `twrdubnndhgbqlaeeabl`)
- **JWT Enforcement:** Unauthenticated `POST /functions/v1/inspect-website` returned HTTP `401` (`verify_jwt: true` confirmed active).
- **CORS Preflight (Allowed):** `OPTIONS` with `Origin: http://localhost:5173` returned `204` with `Access-Control-Allow-Origin: http://localhost:5173`.
- **CORS Preflight (Rejected):** `OPTIONS` with `Origin: https://evil.example` returned `403` with no `Access-Control-Allow-Origin` header.
- **Credential Hygiene:** Zero JWTs, cookies, passwords, or service-role keys were printed, copied, or persisted.

## Local Security & Completeness Regression Suites
- `tests/phase10_5b_cors_remediation.test.js`, `tests/phase10_5_completeness_and_truncation.test.js`, `tests/phase10_2_integration_validation.test.js`, `tests/phase10_1_inspector_fixes.test.js`, `tests/website_inspector_security.test.js`, and 4 related suites: **32/32 passed, 0 failed** (verified in Phase 10.7B prior to this read-only smoke check).
- **Authenticated Live SSRF / Redirect Checks:** **BLOCKED** (`BLOCKED_AUTH_SESSION`).
