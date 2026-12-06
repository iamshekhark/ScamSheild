# Phase 7.5: Gemini-Assisted False Positive Analysis

- The Phase 7.1/7.3 Gemini Shadow AI Reviewer (`shadowAiReviewer.ts`) remains advisory-only and is not counted as ground truth.
- Local `GEMINI_API_KEY` is unset (`False`), so live Gemini advisory calls on the hard-negative dataset were not executed locally (no responses fabricated).
- Deterministic root-cause attribution across all 6 rule-engine false positives (`web-legit-07`, `email-legit-01/03/06`, `msg-legit-02/03`) was established directly from `rules.js` and `detectionEngine.ts` execution.
