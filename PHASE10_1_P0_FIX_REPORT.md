# ScamShield Phase 10.1 — P0 Fix Report

## 1. P0.1 — Incomplete Inspection Never Appears `SAFE`
- **`supabase/functions/inspect-website/index.ts`**:
  - Added `"UNVERIFIED_INCOMPLETE"` to `InspectorVerdict`.
  - Moved `assessInspectionCompleteness(...)` evaluation *before* final verdict assignment.
  - When `(completeness.state === "incomplete" || completeness.state === "failed") && hybrid.finalScore <= 20`, `verdict` is overridden to `"UNVERIFIED_INCOMPLETE"` while preserving `risk_score: hybrid.finalScore` (no artificial inflation).
  - Updated `note` for `"UNVERIFIED_INCOMPLETE"` to `"Inspection incomplete; insufficient evidence is not proof of maliciousness or safety."`.
- **`dashboard/src/components/WebsiteInspector.tsx`**:
  - Added `"UNVERIFIED_INCOMPLETE"` with neutral amber badge (`#f59e0b`, never green `#10b981`) and an explicit incomplete-inspection warning banner.

## 2. P0.2 — `ml/phase9/evidence_fusion.py`
- Applied `completeness = "incomplete"` consistently whenever `dom_inspected === False` for both PaaS and non-PaaS URLs, preventing uninspected URLs from returning `"SAFE"`.
- Preserved separation of `url_model_prediction`, `website_model_prediction`, `rule_evidence`, `threat_intel_evidence`, `inspection_completeness`, and `final_risk_score`.
- Added `test_five_incomplete_phase10_cases_never_return_safe` in `ml/tests/test_phase9_2_evidence_fusion.py`.
