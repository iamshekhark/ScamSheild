# ScamShield Phase 5.8 — Observation Pipeline Report

**Date:** 2026-11-26  
**Target:** `ml/website_model/shadow_pipeline.py`, `supabase/migrations/20261126000000_phase5_4_shadow_observation.sql`

---

## 1. Pipeline Capabilities

- `run_shadow_observation` captures `observation_id`, `inspection_id`, `timestamp`, `schema_version`, `privacy_safe_url`, `registrable_domain`, model outputs (`url-model-v1.0.0`, `v1.1.0`, `v1.2.0`), `disagreement_category`, `inspection_completeness`, `html_dom_extraction_status`, `model_latency_ms`, and `evidence_provenance`.
- `compute_statistical_evidence_summary` separates provenance categories (`controlled_staging`, `synthetic_fixture`, `historical_dataset`, `authorized_real_world`), groups by `registrable_domain`, and excludes failed or unreviewed rows.
