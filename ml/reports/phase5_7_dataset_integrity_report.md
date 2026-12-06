# ScamShield Phase 5.7 — Dataset Integrity Report

**Date:** 2026-11-26  
**Evaluated Dataset:** `ml/datasets/splits_v5_1/` (`dataset_version: 5.1.0`) + `REGRESSION_32_CASES`

---

## 1. Provenance, Leakage & Exclusion Controls

- **Exact & Near-Duplicate Removal (`splits_v5_1`):** `12,368` input -> `22` exact duplicates + `148` near-duplicates removed -> `12,198` clean records (`train=4,270`, `val=1,829`, `test=6,099`).
- **Domain Leakage:** `0` registrable domain overlap across `train`, `validation`, and `test`.
- **Unreviewed / Failed Exclusions:** `0` unreviewed shadow observations or failed inspections were included; model-generated predictions were never converted into labels.
- **Limitation:** `6,074 / 6,099` (`99.59%`) of `splits_v5_1` test samples are URL-only (`tranco_top_1m`, `mitchellkrogza_phishing`, `openphish_feed`) without live HTML bodies; only `25` test samples (`17` legit, `8` malicious) contain curated HTML+DOM features.
