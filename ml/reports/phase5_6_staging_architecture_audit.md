# ScamShield Phase 5.6 — Staging Architecture Audit

**Date:** 2026-11-26  
**Scope:** Existing deployment configs, Supabase project setup, FastAPI shadow bridge, Edge Function, Dashboard, and CI

---

## 1. Audited Infrastructure & Findings

| Asset | Current State | Staging Readiness Finding |
|---|---|---|
| **Supabase Project (`supabase/config.toml`, `supabase/.temp/`)** | Single linked remote project (`supabase/.temp/project-ref`) + local CLI config (`port=54321`, `edge_runtime.port=54323`). | **Only one remote Supabase project is linked.** Per Phase 5.6 safety rules, staging secrets/configs must **not** be pointed at the production Supabase project. |
| **Deployment Config (`render.yaml`, `.github/workflows/ci.yml`)** | `render.yaml` defines `scamshield-mail-service` and `scamshield-dashboard` (static). `.github/workflows/ci.yml` runs Node tests, dashboard build, and extension packaging. | No staging service definition, `Dockerfile`, or `.env.staging.example` exists for `ml/shadow_service`. |
| **Shadow Bridge (`ml/shadow_service/app.py`, `contract.py`)** | FastAPI service with `GET /health`, `GET /ready`, `POST /v1/shadow/url`, `POST /v1/shadow/website`, bearer auth + rotation, SHA-256 verification, 64 KB limit, rate limiting. | Needs `SHADOW_ENVIRONMENT` tagging in `/ready` and dedicated isolated staging deployment manifests. |
| **Edge Function (`supabase/functions/inspect-website/index.ts`)** | Calls `SHADOW_BRIDGE_URL` with `1500 ms` timeout, validates `shadow-feature-contract-v1`, writes `shadow_observations`. | Needs explicit HTTPS enforcement for non-local `SHADOW_BRIDGE_URL` and provenance tagging (`evidence_provenance.campaign_source`). |
| **Dashboard (`dashboard/src/components/ShadowEvaluation.tsx`)** | Displays counts, model coverage, disagreements, reviewed ground truth, and bridge health (`OK`, `Timeouts`, `Failed/Unavailable`). | Needs provenance breakdown (controlled staging vs public vs historical) and p50/p95 latency display. |

---

## 2. Minimum Necessary Changes

1. Add isolated staging deployment files (`ml/shadow_service/Dockerfile`, `ml/shadow_service/render.staging.yaml`, `ml/shadow_service/.env.staging.example`) without modifying `render.yaml` or production secrets.
2. Enforce HTTPS for remote `SHADOW_BRIDGE_URL` in `inspect-website/index.ts` and expose `environment` in `ml/shadow_service/app.py` `/ready`.
3. Extend `ShadowEvaluation.tsx` with provenance separation and latency percentiles (`p50`/`p95`).
4. Run full local staging E2E, production isolation, latency, and security suites (`tests/phase5_6_staging_e2e.test.js`, `ml/tests/test_phase5_6_staging.py`).
