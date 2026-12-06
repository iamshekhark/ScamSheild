# ScamShield Phase 5.5 — Inference Bridge Report

**Date:** 2026-11-26  
**Service:** `ml/shadow_service/app.py`, `ml/shadow_service/contract.py`  
**Edge Function Integration:** `supabase/functions/inspect-website/index.ts`

---

## 1. Implemented Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /health` | None | Liveness probe returning `{"status": "ok", "service": "scamshield-shadow-bridge"}`. |
| `GET /ready` | None | Readiness probe returning loaded vs unavailable models, `feature_contract_version: "shadow-feature-contract-v1"`, and `production_active: false`. |
| `POST /v1/shadow/url` | Bearer token | Runs `url-model-v1.0.0` on validated `ShadowUrlRequest`. |
| `POST /v1/shadow/website` | Bearer token | Runs `url-model-v1.0.0`, `website-content-model-v1.1.0`, and `website-content-model-v1.2.0` on identical redacted `ShadowWebsiteRequest` evidence. |

---

## 2. Non-Blocking Edge Function & Dashboard Integration

- `inspect-website/index.ts` invokes `${SHADOW_BRIDGE_URL}/v1/shadow/website` with a `1500 ms` `AbortController` timeout strictly *after* computing `verdict` and `hybrid.finalScore`.
- Any bridge timeout, HTTP error, or invalid response records `bridge_status` (`timeout` / `unavailable` / `http_<status>`) and `"status": "unavailable"` in `shadow_observations` without affecting the user's inspection response.
- `dashboard/src/components/ShadowEvaluation.tsx` displays **Inference Bridge Health** (`OK: X/N`, `Timeouts: Y/N`, `Failed/Unavailable: Z/N`, `Contract: shadow-feature-contract-v1`).
