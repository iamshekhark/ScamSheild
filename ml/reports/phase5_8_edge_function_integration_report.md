# ScamShield Phase 5.8 — Edge Function Integration Report

**Date:** 2026-11-26  
**Target:** `supabase/functions/inspect-website/index.ts`

---

## 1. Non-Blocking Failure State Granularity

`inspect-website/index.ts` executes shadow bridge calls strictly *after* `verdict` and `hybrid.finalScore` are finalized, and now records distinct `bridge_status` values in `evidence_provenance`:
- `ok` / `partial` / `degraded` (valid bridge response)
- `timeout` (`1500 ms` `AbortController`)
- `auth_failure` (`HTTP 401` / `403`)
- `model_version_mismatch` (returned `model_version` does not match expected key)
- `invalid_response` (missing contract version or `predictions`)
- `bridge_insecure_url` (non-local `http://` rejected)
- `unavailable` (network error or unconfigured)
- `html_dom_extraction_status`: `"ok"` vs `"url_only"` (when stripped body text is empty).
