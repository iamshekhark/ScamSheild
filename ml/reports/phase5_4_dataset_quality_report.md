# ScamShield Phase 5.4 — Dataset Quality & Human Review Report

**Date:** 2026-11-26  
**Module:** `submit_human_review` & `build_reviewed_dataset_v5_4` in `ml/website_model/shadow_pipeline.py`

---

## 1. Human Review Workflow & Poisoning Prevention

- Supported review states in `shadow_review_labels`: `confirmed_legitimate`, `confirmed_malicious`, `suspicious_unconfirmed`, `inconclusive`, `insufficient_evidence`, `duplicate_case`.
- **Anti-Poisoning Guards:**
  1. `confirmed_legitimate` and `confirmed_malicious` require non-empty `reviewer_id` and `evidence_notes` (`>= 10` characters; enforced in both Python and PostgreSQL RLS `WITH CHECK`).
  2. Failed inspections (`inspection_completeness == "failed"`) cannot be marked `confirmed_*`.
  3. Unverified user reports (`user_feedback`) and unreviewed shadow predictions are **never** converted into training labels.
  4. Duplicate observations are removed via SHA-256 fingerprint (`privacy_safe_url || registrable_domain`).
  5. Approved observations are grouped by registrable domain (`group_split`) with zero domain leakage across `train`, `validation`, and `test`.
