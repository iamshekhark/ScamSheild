# ScamShield Phase 5.5 — Integration Test Report

**Date:** 2026-11-26  
**Suites:** `tests/phase5_5_bridge_integration.test.js`, `ml/tests/test_phase5_5_shadow_bridge.py`

---

## 1. Executed Integration Checks

- **Live `uvicorn` Process Integration (`tests/phase5_5_bridge_integration.test.js`):**
  - Spawned `uvicorn ml.shadow_service.app:app` on `127.0.0.1:18955` with ephemeral `SHADOW_BRIDGE_TOKEN`.
  - Verified `GET /health` (`200`), `GET /ready` (`ready: true`, `production_active: false`, `feature_contract_version: "shadow-feature-contract-v1"`), unauthenticated `POST /v1/shadow/website` (`401`), and authenticated `POST /v1/shadow/website` (`200`, `bridge_status: "ok"`, all 3 models `"status": "executed"`, `production_active: false`).
- **Edge Function & Dashboard Wiring:** Verified `inspect-website/index.ts` bounded `1500 ms` timeout, `bridge_timeout`/`bridge_unreachable` fallbacks, and `ShadowEvaluation.tsx` bridge health display.
- **Full Regression:** `58/58` Node.js tests passed, `27/27` Python ML tests passed, and `npm --prefix dashboard run build` exited `0`.
