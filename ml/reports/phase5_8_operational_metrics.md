# ScamShield Phase 5.8 — Operational Metrics Report

**Date:** 2026-11-26

---

## 1. Current Operational Counts

- **Live Remote Staging Observations:** **`0`** (blocked on missing staging Supabase project & cloud deployment).
- **Local Controlled Staging Bridge Benchmark (`tests/phase5_6_staging_e2e.test.js`):** `20/20` requests succeeded (`p50 = 62.82 ms`, `p95 = 68.07 ms`, `p99 = 68.07 ms`).
- **Dashboard (`ShadowEvaluation.tsx`):** Displays `HTML/DOM` vs `URL-only` counts, `Reviewed` vs `Unreviewed` counts, `p50/p95` latency, provenance counts, and explicit denominators (`0/0` never shown as `100%`).
