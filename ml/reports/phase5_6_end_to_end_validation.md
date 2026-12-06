# ScamShield Phase 5.6 — End-to-End Staging Validation Report

**Date:** 2026-11-26  
**Suite:** `tests/phase5_6_staging_e2e.test.js` (against live local `uvicorn` staging bridge on `127.0.0.1:18956`)

---

## 1. Observed 9-Case End-to-End Matrix Results

| Test ID | Type | Production Verdict (Score) | `url-model-v1.0.0` | `website-v1.1.0` | `website-v1.2.0` (`ms`) | Outcome |
|---|---|---|---:|---:|---:|---|
| `STG-01` | Legitimate (`irctc.co.in`) | `SAFE SIGNALS DETECTED` (`0`) | `malicious` | `legitimate` | `legitimate` (`2.721`) | **PASS** |
| `STG-02` | Safe payment (`paytmpayments.com`) | `SAFE SIGNALS DETECTED` (`0`) | `malicious` | `legitimate` | `legitimate` (`2.105`) | **PASS** |
| `STG-03` | Simulated phishing (`amaz0n-security-verify.xyz`) | `CRITICAL RISK` (`100`) | `malicious` | `phishing` | `phishing` (`2.634`) | **PASS** |
| `STG-04` | Fake support (`microsoft-certified-helpline.online`) | `CRITICAL RISK` (`100`) | `malicious` | `legitimate` | `phishing` (`2.138`) | **PASS** |
| `STG-05` | Suspicious download (`quick-support-update.click`) | `CRITICAL RISK` (`100`) | `malicious` | `phishing` | `phishing` (`2.001`) | **PASS** |
| `STG-06` | Ambiguous (`example-promo-portal.info`) | `SAFE SIGNALS DETECTED` (`0`) | `malicious` | `legitimate` | `legitimate` (`1.868`) | **PASS** |
| `STG-07` | Incomplete HTML (`partial-site.example.org`) | `SAFE SIGNALS DETECTED` (`0`) | `legitimate` | `legitimate` | `legitimate` (`1.795`) | **PASS** |
| `STG-08` | URL-only (`POST /v1/shadow/url`, `amazon.in`) | N/A | `executed` | N/A | N/A | **PASS** |
| `STG-09` | Auth failure (`401`) & failure isolation | `SAFE SIGNALS DETECTED` (`0`) | Rejected (`401`) | Isolated | Isolated | **PASS** |

- **Note:** Remote Supabase DB persistence (`shadow_observations`) was not executed against a cloud DB because no staging Supabase project is provisioned.
