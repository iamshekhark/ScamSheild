# ScamShield Phase 5.6 — Observation Campaign Report

**Date:** 2026-11-26

---

## 1. Provenance Separation & Current Observation Counts

| Category | Count | Source / Notes |
|---|---:|---|
| **Controlled Staging Tests (Local `uvicorn`)** | `7` website + `1` URL | Executed in `tests/phase5_6_staging_e2e.test.js` (`STG-01`–`STG-08`). |
| **Live Remote Staging Supabase Observations** | **`0`** | Staging Supabase project not provisioned; zero fake observations generated. |
| **Authorized Public Live Crawls** | **`0`** | External internet access blocked in sandbox; no indiscriminate crawling. |
| **Historical Dataset Evaluations (`v5_1`)** | `6,099` test | Separate offline benchmark in `ml/datasets/splits_v5_1/`. |

- No synthetic fixture or unreviewed prediction is presented as a real-world observation or ground-truth label.
