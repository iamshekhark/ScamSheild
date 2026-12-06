# ScamShield Phase 5.8 — Statistical Evidence Report

**Date:** 2026-11-26

---

## 1. Statistical Evidence & 3,000-Domain Checkpoint

- **Live Staging Confirmed Legitimate Domains:** **`0 / 3,000`** (`checkpoint_3000_met: false`).
- **Live Staging Confirmed Malicious Domains:** **`0`**.
- **Historical Offline Benchmark (`splits_v5_1`, `test_phase5_7`):** `3,134` legitimate (`99.59%` URL-only, `0.41%` HTML+DOM), `v1.1.0` FPR `0.160%` (`5/3134` @ `0.50`), `v1.2.0` FPR `0.191%` (`6/3134` @ `0.50`).
- **Verification of Grouping Logic (`test_phase5_8_evidence.py`):** Confirmed `compute_statistical_evidence_summary` deduplicates repeated pages per `registrable_domain`, separates provenance categories, and excludes failed/unreviewed rows.
