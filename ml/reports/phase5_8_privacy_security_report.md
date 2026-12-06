# ScamShield Phase 5.8 — Privacy & Security Report

**Date:** 2026-11-26

---

## 1. Verified Privacy & Security Controls

- **Zero Credential / Raw HTML Retention:** Passwords, OTPs, UPI PINs, cookies, tokens, auth headers, and card/account numbers are redacted (`privacy_safe_url`, `redact_sensitive_text`); `raw_html_stored: false`.
- **RLS Isolation:** `shadow_observations` allows `SELECT` only for `auth.uid() = user_id` (writes restricted to `service_role`); `shadow_review_labels` enforces `auth.uid() = reviewer_id` and `length(trim(evidence_notes)) >= 10`.
- **SSRF & Bridge Controls:** Bridge never fetches URLs; `inspect-website/index.ts` preserves all IPv4/IPv6/nonstandard/metadata/redirect SSRF checks and blocks non-local HTTP bridge URLs.
