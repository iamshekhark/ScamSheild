# ScamShield Phase 5.10 — Independent Verification Report

**Date:** 2026-11-26  
**Primary Files:** `dashboard/src/components/ShadowEvaluation.tsx`, `supabase/migrations/20261126000000_phase5_4_shadow_observation.sql`

---

## 1. Independent Verification Workflow

Implemented inside the existing `ShadowEvaluation.tsx` dashboard:

- **Supported Review Labels:**
  - `confirmed_legitimate`
  - `confirmed_malicious`
  - `inconclusive`
  - `needs_more_evidence` (stored as `insufficient_evidence` in `shadow_review_labels.review_status` to respect existing SQL CHECK constraint without altering production schema)
  - `suspicious_unconfirmed` / `duplicate_case`
- **Mandatory Audit Fields:**
  - `reviewer_id` (authenticated user UUID required)
  - `evidence_notes` (minimum 10 characters enforced both in UI and RLS policy)
  - `review_provenance` (explicit source selector: manual inspection, WHOIS/DNS/TLS, official brand registry, sandbox detonation, independent threat intel feed)
  - `reviewed_at` (ISO timestamp)
  - Optional second-reviewer confirmation (`second_reviewer:<id>` provenance tag)

---

## 2. Anti-Circularity & Domain Leakage Guards

- Production verdict and candidate model predictions **never** establish ground truth.
- Unreviewed observations are excluded from Accuracy, Precision, Recall, FPR, and FNR (`computeShadowMetrics`).
- `accuracyV12`, `precisionV12`, and `recallV12` return `null` (`"Insufficient ground truth"`) unless both `confirmed_legitimate` and `confirmed_malicious` executed records exist.
- Domain-grouped splitting (`ml/tests/test_phase5_website_model.py`, `test_phase5_1_website_model.py`) prevents domain leakage across train/val/test splits.
