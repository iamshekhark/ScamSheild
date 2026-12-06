# ScamShield Phase 5.7 — Independent Architecture & Dataset Audit

**Date:** 2026-11-26  
**Scope:** Phase 5.3–5.6 reports, `ml/artifacts/registry.json`, `ml/datasets/splits_v5_1/`, `ml/website_model/evaluate_phase5_7.py`

---

## 1. Phase 5.6 Prerequisite Status

- **Phase 5.6 Final Status:** `STAGING CONFIGURATION READY — DEPLOYMENT NOT VERIFIED`.
- **Verified:** Local `uvicorn` staging bridge (`127.0.0.1:18956`), `30/30` offline-vs-bridge parity, `59/59` Node tests, `30/30` Python tests.
- **Missing Prerequisites:** Remote cloud deployment and a separate staging Supabase project (`0` live remote Supabase shadow observations collected).

---

## 2. Verified Artifact & Dataset Inventory

| Item | Count / Value | Provenance / Notes |
|---|---|---|
| **Active Production ML Models (`registry.json`)** | `0` (`active_version: null`, `production_active: false`) | All candidate models remain shadow-only. |
| **Evaluated ML Candidates** | `3`: `url-model-v1.0.0`, `website-content-model-v1.1.0`, `website-content-model-v1.2.0` | All artifacts verified intact (unmodified). |
| **Offline `splits_v5_1` Test Set** | `6,099` (`3,134` legit, `2,965` malicious) | `6,074` URL-only (`tranco_top_1m`, `mitchellkrogza_phishing`, `openphish_feed`, `verified_samples`), `25` curated HTML+DOM. |
| **Unique Registrable Domains (Test)** | `~4,100+` (0 domain overlap with train/val) | Grouped by `public_suffix_list_registrable_domain`. |
| **Live Remote Shadow Observations** | **`0`** | No staging/prod remote observations fabricated. |
| **Confirmed Live Reviewer Labels** | **`0`** | Offline `splits_v5_1` + `REGRESSION_32_CASES` used for validation. |
