# ScamShield Phase 5.5 — Architecture Audit

**Date:** 2026-11-26  
**Scope:** Edge Functions, Python ML Inference, Artifacts, Registry, Shadow Pipeline, Database Schema & Dependencies

---

## 1. Audited Entry Points & Feature Contracts

| Component | Path | Key Contract / Findings |
|---|---|---|
| **Edge Function** | `supabase/functions/inspect-website/index.ts` | Fetches live HTML safely (SSRF-hardened), runs `analyzeUrlIntelligence`, `parseUntrustedHtml`, `analyzeTextAndEmailIntelligence`, `calculateDeterministicScore`, `combineHybridScore`, then logs `shadow_observations` in a non-blocking `try/catch`. Currently records `"status": "unavailable"` (`reason: "python_offline_shadow"`) for Python joblib models. |
| **URL Model** | `ml/url_model/predict.py` & `ml/artifacts/registry.json` | Loads `url_model_latest.joblib` / registered `url-model-v1.0.0`. `featurizer` expects `[{"url": normalize_url(url)}]`. Outputs `classes`, `calibrator.transform_probs`, `uncertainty_threshold`. |
| **Website v1.1.0** | `ml/artifacts/website_model_website-content-model-v1.1.0.joblib` | `Structured_RandomForest` (`24` structured URL+DOM features via `extract_website_all_structured_v5_1`), `tuned_threat_threshold = 0.65`, isotonic calibrator. |
| **Website v1.2.0** | `ml/artifacts/website_model_website-content-model-v1.2.0.joblib` | `Hybrid_URL_Content_Structured_LR` (`WebsiteHybridV51Featurizer`: URL `char_wb` TF-IDF + `title+body` word TF-IDF + `24` scaled structured features), isotonic calibrator. |
| **Shadow Pipeline** | `ml/website_model/shadow_pipeline.py` | Implements `privacy_safe_url`, `redact_sensitive_text`, `run_shadow_observation`, `classify_disagreement`, `submit_human_review`, `build_reviewed_dataset_v5_4`. |
| **Database & RLS** | `supabase/migrations/20261126000000_phase5_4_shadow_observation.sql` | `shadow_observations` (service-role write, user `SELECT` own rows) & `shadow_review_labels`. |
| **Python Runtime** | `python 3.14.6` | `fastapi`, `uvicorn`, `pydantic`, `scikit-learn 1.9.1`, `joblib 1.6.0`, `numpy`, `scipy` are **installed**. `skl2onnx`, `onnx`, `onnxruntime` are **not installed**. |

---

## 2. Bottlenecks & Constraints Identified

1. **Runtime Boundary:** Supabase Edge Functions run in Deno (TypeScript/Wasm) and cannot directly unpickle `joblib` scikit-learn + `scipy.sparse` + custom Python `WebsiteHybridV51Featurizer` objects.
2. **Preprocessing Parity:** `WebsiteHybridV51Featurizer` relies on Python `scrub_pii`, `normalize_text`, `TfidfVectorizer`, `StandardScaler`, and `Calibrator` — reimplementing these in TypeScript risks silent feature drift.
3. **URL Model Input Shape:** `ml/url_model/predict.py` passes `[{"url": norm}]` to `bundle["featurizer"]`, which must be matched in the shadow bridge.
