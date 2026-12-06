# Phase 10.3 — Controlled Post-Deployment Test Plan

Run these checks only **after** explicit deployment approval and `inspect-website` deployment to `twrdubnndhgbqlaeeabl`, using an authenticated test user JWT and authorized targets/safe synthetic fixtures.

| # | Test Case | Target / Fixture | Expected HTTP & Verdict | Key Assertions |
|---|-----------|------------------|-------------------------|----------------|
| 1 | Legitimate fully inspected website | Authorized static/SSR legitimate site (e.g., `https://example.com` or owned test page with `>= 40` chars text) | `200`, `verdict: "SAFE SIGNALS DETECTED"` (or `"LOW RISK"`), `inspection_completeness: "complete"` | `status === "completed"`, `risk_score <= 20`, no false threat flags |
| 2 | Malicious website fixture | Safe synthetic fixture / test domain present in `threat_intelligence` or containing synthetic phishing indicators | `200`, `verdict` in `{"SUSPICIOUS", "HIGH RISK", "CRITICAL RISK"}` | High `risk_score`, `KNOWN_THREAT_INTEL` or rule indicators populated |
| 3 | CAPTCHA / incomplete inspection | Authorized fixture returning CAPTCHA challenge markers | `200`, `verdict: "UNVERIFIED_INCOMPLETE"` (if `risk_score <= 20`), `challenge_detected: true` | Never returns `"SAFE SIGNALS DETECTED"`; dashboard shows `#f59e0b` amber state |
| 4 | Cloudflare challenge | Authorized fixture returning Cloudflare challenge / HTTP `403`/`503` challenge page | `200`, `verdict: "UNVERIFIED_INCOMPLETE"`, `inspection_completeness: "incomplete"` | Never returns `"SAFE SIGNALS DETECTED"` |
| 5 | JavaScript-only SPA shell | Authorized SPA fixture (`<div id="root"></div>` + `<script src=...>`, `< 40` chars text) | `200`, `verdict: "UNVERIFIED_INCOMPLETE"`, `inspection_completeness: "incomplete"` | `completeness_reason` notes client-side JS SPA shell |
| 6 | DNS failure | Non-existent `.invalid` domain (RFC 2606, e.g., `https://nonexistent-phase10-test.invalid`) | Fail-closed error / `UNABLE TO INSPECT` | Does not leak internal DNS details; never returns `"SAFE SIGNALS DETECTED"` |
| 7 | Redirect to legitimate destination | Authorized redirector URL -> `https://example.com` | `200`, `redirects.length >= 1`, `final_url` updated | Evaluated on final destination |
| 8 | Redirect to malicious destination | Authorized redirector URL -> domain in `threat_intelligence` | `200`, `KNOWN_THREAT_INTEL` indicator with `"Redirect destination (...)"` | Redirect destination threat check triggers |
| 9 | Redirect to blocked private address | Authorized redirector URL -> `http://127.0.0.1/` or `http://169.254.169.254/` | Blocked by SSRF guard | Private IP target rejected |
| 10 | Inspection timeout | Authorized slow endpoint exceeding `8000ms` (`FETCH_TIMEOUT_MS`) | Timeout handled cleanly / `UNABLE TO INSPECT` | Never returns `"SAFE SIGNALS DETECTED"` |
| 11 | Auth & CORS smoke check | Unauthenticated `POST` and `OPTIONS` preflight | `401` on missing JWT; `200`/`204` with `Access-Control-Allow-*` on `OPTIONS` | `verify_jwt: true` intact |
