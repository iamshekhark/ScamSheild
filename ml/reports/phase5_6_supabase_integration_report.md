# ScamShield Phase 5.6 — Staging Supabase Integration Report

**Date:** 2026-11-26

---

## 1. Environment Separation Finding

- `supabase/.temp/project-ref` shows **only one** remote Supabase project is linked.
- Per Phase 5.6 safety rules (*"If only one Supabase project is available, do not point staging changes at production"*), no staging secrets (`SHADOW_BRIDGE_URL`, `SHADOW_BRIDGE_TOKEN`) were pushed to the linked remote Supabase project, and no production Edge Function was deployed.

---

## 2. Verified Integration Controls (`inspect-website/index.ts` & `ShadowEvaluation.tsx`)

- **HTTPS Enforcement for Remote Bridge:** `inspect-website/index.ts` rejects any non-local `http://` `SHADOW_BRIDGE_URL` with `bridge_status = "bridge_insecure_url"` (only `https://` remote or `http://127.0.0.1`/`http://localhost` local testing is permitted).
- **Provenance Tagging:** `evidence_provenance` records `campaign_source` (`SHADOW_CAMPAIGN_SOURCE`), `environment` (`SHADOW_ENVIRONMENT`), `bridge_status`, and `feature_contract_version: "shadow-feature-contract-v1"`.
- **Dashboard Visibility (`ShadowEvaluation.tsx`):** Displays `p50/p95` latency and separates `Staging`, `Public`, and `Synthetic` observation counts.
