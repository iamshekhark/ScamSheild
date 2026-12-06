# Phase 7.1: Shadow Review & Statistical Integrity Report

## Non-Mutation Guarantees
- **Human Ground Truth Preserved:** `shadowAiReviewer.ts`, `generate-insights/index.ts`, and `ShadowAiReviewPanel.tsx` never insert, update, or delete rows in `shadow_review_labels`.
- **Advisory Reference Only:** Clicking **"Use AI assessment as review reference"** in `ShadowAiReviewPanel.tsx` only appends a clearly labeled advisory draft string into the local `evidenceNotes` textarea; a human analyst must independently choose a label and submit the form.
- **Production & Model Isolation:** Gemini never alters `production_verdict`, `production_score`, `shadow_observations`, model thresholds, or `production_active` flags, and never triggers model training or promotion.

## Statistical Integrity
- `computeShadowMetrics` in `dashboard/src/components/ShadowEvaluation.tsx` computes accuracy, FPR, FNR, and confirmed counts exclusively from `shadow_review_labels` (`confirmed_legitimate` and `confirmed_malicious`).
- Gemini AI assessments are stored separately in `shadow_ai_reviews` and displayed in their own purple advisory card, never counted as ground truth or model accuracy.
