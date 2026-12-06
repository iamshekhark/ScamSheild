# ScamShield Phase 5.4 — Privacy & Data Minimization Review

**Date:** 2026-11-26  
**Scope:** `shadow_pipeline.py`, `inspect-website/index.ts`, `20261126000000_phase5_4_shadow_observation.sql`

---

## 1. Data Minimization Controls

- **Never Stored:** Passwords, OTPs, UPI PINs, authentication cookies, `Authorization` headers, `Set-Cookie`, session tokens, credit/debit card numbers, raw HTML bodies (`raw_html_stored: false`), or full page screenshots.
- **URL Sanitization (`privacy_safe_url`):** Strips fragments and replaces values of sensitive query parameters (`token`, `access_token`, `id_token`, `refresh_token`, `code`, `state`, `session`, `sid`, `auth`, `password`, `otp`, `pin`, `upi_pin`, `cvv`, `key`, `secret`, `api_key`, `email`, `phone`, `mobile`) with `[REDACTED]`.
- **Text Redaction (`redact_sensitive_text`):** Applies `scrub_pii` plus regex redaction for `Authorization:`, `Cookie:`, inline `otp=/password=/token=` assignments, and 12–19 digit card/account numbers, capped at `1,000` characters.
- **Retention & Access:** `shadow_observations.expires_at` defaults to `90 days`, and RLS restricts `SELECT` to `auth.uid() = user_id` while restricting writes to `service_role`.

---

## 2. Privacy Trade-Offs

- Not persisting raw HTML prevents storing accidental PII or session tokens embedded in rendered DOM, at the cost of not being able to retroactively re-extract new HTML regex features from historical shadow rows without re-fetching.
