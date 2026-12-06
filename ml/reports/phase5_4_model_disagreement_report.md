# ScamShield Phase 5.4 — Model Disagreement Analysis Report

**Date:** 2026-11-26  
**Module:** `classify_disagreement` in `ml/website_model/shadow_pipeline.py`

---

## 1. Disagreement Taxonomy

Disagreements between the production deterministic engine and shadow candidates (`url-model`, `website-content-model-v1.1.0`, `website-content-model-v1.2.0`) are never resolved by averaging scores. Instead, each observation is classified into one of 8 explicit categories:

1. `inspection_failure` — Page load/extraction failed (`inspection_completeness == "failed"`).
2. `missing_evidence` — Partial extraction or no candidate models executed.
3. `model_uncertainty` — Candidate probabilities fall in the `[0.35, 0.65]` uncertainty band with conflicting labels.
4. `potential_false_positive` — Production verdict is safe (`score < 40`), at least one candidate predicts threat, and candidates disagree.
5. `requires_manual_review` — Production verdict is safe (`score < 40`) while all executed candidates predict threat.
6. `potential_false_negative` — Production verdict is threat (`score >= 40`) while all executed candidates predict `legitimate`.
7. `label_uncertainty` — Candidates disagree on threat vs legitimate while production also flags threat.
8. `agreement` — Production and executed candidates align.

---

## 2. Safeguards

- Disagreements are queued for analyst review (`shadow_review_labels`) and are never assumed to be confirmed errors or converted into training labels automatically.
