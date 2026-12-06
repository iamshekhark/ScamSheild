# ScamShield Phase 5.5 — Service Security Report

**Date:** 2026-11-26  
**Target:** `ml/shadow_service/app.py`, `supabase/functions/inspect-website/index.ts`, `dashboard/src/components/ShadowEvaluation.tsx`

---

## 1. Implemented & Verified Controls

| Control | Implementation | Verification |
|---|---|---|
| **Bearer Auth & Secret Rotation** | Constant-time `hmac.compare_digest` against `SHADOW_BRIDGE_TOKENS` (comma-separated) / `SHADOW_BRIDGE_TOKEN`. Fails closed (`503`) if unconfigured. | `test_health_readiness_and_auth_controls` (`401`/`200` PASS) |
| **No Hardcoded / Frontend Secrets** | Secrets read from environment only; `ShadowEvaluation.tsx` has zero bridge secrets. | `tests/phase5_5_bridge_integration.test.js` (PASS) |
| **SHA-256 Artifact Integrity** | `ModelStore` verifies each artifact's SHA-256 against `ml/artifacts/registry.json` and refuses `production_active: true`. | `test_corrupted_or_missing_model_handled_gracefully` (PASS) |
| **Request Size & Rate Limits** | `64 KB` max body middleware (`413`) + sliding-window rate limiter (`429`). | `test_schema_validation_and_size_limit` (`413` PASS) |
| **Input & Model Allowlisting** | Pydantic `extra="forbid"`, `http`/`https` scheme enforcement, no URL fetching, no file loading, no training endpoints, allowlisted model versions only. | `test_schema_validation_and_size_limit` (`422` PASS) |
| **Privacy Redaction** | `privacy_safe_url` + `redact_sensitive_text` applied before inference; `raw_html_stored: false`. | `test_privacy_redaction_and_url_sanitization` (PASS) |
