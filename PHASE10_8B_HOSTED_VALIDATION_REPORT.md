# Phase 10.8B — Hosted Validation Report (`inspect-website` v17)

## Preconditions & Environment
- **Timestamp:** `2026-12-05T13:26:24+05:30`
- **Project Ref:** `twrdubnndhgbqlaeeabl`
- **Hosted Function:** `inspect-website`, `version: 17`, `status: ACTIVE`, `verify_jwt: true`
- **Dashboard:** `http://localhost:5173/` (`Environment: Cloud Active`, authenticated session)
- **Changes Made:** **None** — no source files, deployments, secrets, database schemas, migrations, RLS, or auth settings were modified.

## Summary of Test Cases (A–F)
| Case | Description | Status | Evidence Source |
|------|-------------|--------|-----------------|
| A | Baseline (`https://example.com`) | **PASS** | Hosted live (`inspect-website` v17 via authenticated Dashboard UI) |
| B | Oversized synthetic HTML (> 512 KB) | **BLOCKED** | No authorized public HTTPS >512 KB fixture endpoint available; SSRF protection preserved (did not weaken to reach local `127.0.0.1`). |
| C | Small static HTML synthetic fixture | **BLOCKED** (Note: `https://example.com` in Case A already demonstrated `< 200` char `partial` static HTML + `dynamic_content_inspected: false` UI disclosure) | No separate authorized public HTTPS synthetic fixture deployed. |
| D | Redirect fixture (public HTTPS → public HTTPS) | **BLOCKED** | No authorized public HTTPS redirect fixture deployed. |
| E | Incomplete / error responses (CAPTCHA, 403/429/5xx) | **BLOCKED** | No authorized public HTTPS challenge/error fixtures deployed. |
| F | Security regression (`401` unauthenticated, `403` evil origin, `204` localhost, SSRF intact, no credential leaks) | **PASS** | Hosted live (`twrdubnndhgbqlaeeabl`) + v17 metadata check |

## Remaining Risks & Observations
1. **Live Coverage Gap (Cases B–E):** Because no authorized public HTTPS synthetic fixture server is deployed, oversized truncation (`> 512 KB`), public redirect chains, and challenge/4xx/5xx paths remain verified locally rather than live against hosted v17.
2. **`partial` (`< 200` chars) Verdict Behavior:** On `https://example.com`, `inspection_completeness` was `"partial"` (`static_html_analysis_complete: false`, `dynamic_content_inspected: false`) and the UI displayed `PARTIAL`, `Dynamic browser content not inspected`, and the amber completeness notice banner, while `verdict` remained `"SAFE SIGNALS DETECTED"` (since v17 gates `UNVERIFIED_INCOMPLETE` on `incomplete`, `failed`, or `response_truncated`, not non-truncated `< 200`-char `partial` responses).

## Final Status
`HOSTED_VALIDATION_PARTIAL`
