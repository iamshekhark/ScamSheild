# ScamShield Phase 5.4 — Security & Isolation Test Report

**Date:** 2026-11-26  
**Suites:** `tests/phase5_4_shadow_isolation.test.js`, `ml/tests/test_phase5_4_shadow_pipeline.py`

---

## 1. Verified Security & Isolation Invariants

- **RLS & Anti-Poisoning (`20261126000000_phase5_4_shadow_observation.sql`):**
  - `shadow_observations`: RLS enabled; authenticated users can `SELECT` only `auth.uid() = user_id`; no `INSERT/UPDATE/DELETE` policy for `authenticated` (service-role only).
  - `shadow_review_labels`: RLS enabled; `auth.uid() = reviewer_id` enforced on `SELECT/INSERT/UPDATE` with `length(trim(evidence_notes)) >= 10`.
- **Production Verdict Isolation (`inspect-website/index.ts`):**
  - Shadow observation insert executes inside `try { ... } catch {}` strictly *after* `verdict` and `hybrid.finalScore` are computed.
  - Candidate models remain `production_active: false` and cannot trigger warnings or blocking.
- **SSRF & Existing Protections:** All Phase 5.1/5.2/5.3 SSRF checks remain intact and passing.
