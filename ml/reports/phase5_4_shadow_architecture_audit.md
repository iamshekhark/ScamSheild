# ScamShield Phase 5.4 — Shadow Architecture Audit

**Date:** 2026-11-26  
**Scope:** Existing ScamShield Edge Functions, ML Registry, Database Schema, Dashboard, and Test Suites

---

## 1. Audited Components & Existing Capabilities

| Component | Current State | Reusable Assets | Shadow Mode Gap |
|---|---|---|---|
| **Website Inspector (`supabase/functions/inspect-website/index.ts`)** | SSRF-hardened live HTML/DOM & deterministic rule inspection (`analyzeUrlIntelligence`, `analyzeTextAndEmailIntelligence`, `calculateDeterministicScore`, `combineHybridScore`) | `urlIntel`, `parsed` DOM flags, `indicators`, `ruleScore`, `hybrid.finalScore`, `verdict`, `redirects` | Does not emit structured shadow observation records for `website-content-model-v1.1.0`, `v1.2.0`, or `url_model`. |
| **Model Registry (`ml/artifacts/registry.json`)** | Tracks `email`, `url`, `ocr`, `message`, `website_content` (`v1.0.0`, `v1.1.0`, `v1.2.0`) with `active_version: null` and `production_active: false` | `load_registry()`, artifact SHA-256 verification, calibration metadata | No live shadow execution telemetry or disagreement log linked to registry versions. |
| **ML Inference (`ml/url_model/predict.py`, `ml/website_model/`)** | `url-model-v1.0.0`, `website-content-model-v1.1.0`, `website-content-model-v1.2.0` | `get_raw_scores_and_probs`, `calibrator.transform_probs`, `extract_website_all_structured_v5_1` | No unified shadow observation runner comparing all models on identical extracted evidence. |
| **Database Schema (`supabase/migrations/`)** | 7 migrations with RLS enabled on `scan_history`, `scam_indicators`, `user_feedback`, `threat_intelligence`, `ai_insights`, `payment_scan_results`, `email_scan_results` | Existing `auth.users` RLS pattern (`user_id = auth.uid()` + service-role write pattern) | No `shadow_observations` or `shadow_review_labels` table for isolated shadow telemetry and human review. |
| **Review & Dataset Pipeline (`ml/pipeline/review_workflow.py`, `ml/prepare_datasets.py`)** | Analyst review workflow & `group_split` by registrable domain | `extract_registrable_domain`, `scrub_pii`, `group_split` | Needs shadow-observation ingestion, disagreement categorization, and reviewed-only dataset export (`splits_v5_4`). |
| **Dashboard (`dashboard/src/App.tsx`, `WebsiteInspector.tsx`)** | React + Tailwind SOC dashboard with lazy-loaded tabs | Existing `Tab` union, sidebar nav, `supabase` client, dark SOC cards | Needs an integrated `ShadowEvaluation` tab displaying denominators, disagreements, and reviewed vs unreviewed separation. |

---

## 2. Design Principles for Phase 5.4

1. **Zero Production Impact:** Shadow observations are appended in a non-blocking `try/catch` / isolated pipeline; changing or failing a shadow model **never** alters `inspect-website` verdicts, scores, or blocking decisions.
2. **Reuse Over Duplication:** Reuse `ml/artifacts/registry.json`, `ml/url_model/predict.py`, `ml/calibration/calibrate.py`, `ml/training/prepare_datasets.py`, and `dashboard/src/App.tsx`.
3. **Privacy by Default:** Strip/redact passwords, OTPs, UPI PINs, cookies, session tokens, auth headers, and raw HTML before persisting shadow records.
