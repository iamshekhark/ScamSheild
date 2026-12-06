# ScamShield Phase 5.6 — Security Report

**Date:** 2026-11-26  
**Suites:** `ml/tests/test_phase5_6_staging.py`, `ml/tests/test_phase5_5_shadow_bridge.py`, `tests/phase5_4_shadow_isolation.test.js`, `tests/website_inspector_security.test.js`

---

## 1. Verified Security Controls

- **Auth & Token Rotation:** Rejects missing/invalid tokens (`401`); supports rotated tokens via `SHADOW_BRIDGE_TOKENS`.
- **Rate Limiting:** Enforced `429 Too Many Requests` on 4th request when `SHADOW_RATE_LIMIT_PER_MIN=3` (`test_staging_environment_ready_and_rate_limiting`).
- **Oversized & Invalid Schemas:** Enforced `413` (`> 64 KB`) and `422` on extra fields, `file://` schemes, and unallowlisted model versions.
- **Artifact Integrity & Secret Hygiene:** SHA-256 verification against `registry.json`; zero hardcoded secrets in `Dockerfile`, `render.staging.yaml`, `.env.staging.example`, or `ShadowEvaluation.tsx`.
- **Remote HTTPS & 90-Day Retention:** `inspect-website/index.ts` blocks non-local `http://` bridge URLs (`bridge_insecure_url`); `shadow_observations.expires_at` enforces `90-day` retention with RLS enabled.
- **SSRF Preservation:** Bridge never fetches URLs; all SSRF/IPv4/IPv6/nonstandard/metadata protections remain enforced in `inspect-website/index.ts`.
