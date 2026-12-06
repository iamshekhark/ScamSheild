# ScamShield — Phase 0: Model Reliability Baseline

**Date:** 2026-12-06  
**Git Commit:** `2864c3bb1fba3a7eb3a082ace063fbc790e2cbe7`  
**Artifact Backup Location:** `backup/ml-phase0-baseline-20261206/artifacts/` (15 files backed up, untouched)  
**Python Runtime:** Python `3.14.6`, `scikit-learn 1.9.1`, `pandas 3.1.0`, `numpy 2.4.6`, `joblib 1.6.0`

---

## 1. Repository ML & Inference Inventory

### 1.1 Production Detection (Active)
- **Deterministic Rules Engine (`supabase/functions/_shared/detectionEngine.ts`)**: Active production scoring (`risk_score` 0–100, `low`/`medium`/`high`/`critical` severity, indicator list) with optional Gemini AI enrichment.
- **ML Registry Active Versions (`ml/artifacts/registry.json`)**:
  - `email.active_version`: `null`
  - `url.active_version`: `null`
  - `ocr.active_version`: `null`
  - `message.active_version`: `null`
  - `website_content.active_version`: `null`
- **Chrome Extension Offline JSON Models (`extension/models/model_manifest.json`)**:
  - `url_classifier.json`, `text_email_classifier.json`, `payment_classifier.json` — all marked `"activation_status": "disabled_insufficient_sample_size"`, `"is_production_ready": false` (trained on 13–29 samples).

### 1.2 Shadow-Only & Experimental Models (`production_active: false`)
1. **URL Models**:
   - `url-model-v1.0.0` (`Structured_RandomForest`, dataset v2.2.0)
   - `url-model-v2.0.0` (`Structured_HistGradientBoosting`, dataset v2.3.0)
   - `url-model-v3.0.0-shadow` (Phase 9, `CharWB TF-IDF + Structured`, dataset in `scamshield-intelligence/`, `train=8,644`, `cal=1,735`, `test=1,957`)
   - `url-model-v3.1.0-shadow` (Phase 9.2, 27 structured features + char_wb TF-IDF)
   - `url-model-v3.2.0-shadow` (Phase 9.3, context-aware PaaS suffix stripping `Phase9_3UrlFeaturizer`)
2. **Website Content Models**:
   - `website-content-model-v1.0.0` (`Hybrid_TFIDF_Structured_LR`, dataset v5.0.0-alpha: 20 train / 6 val / 6 test)
   - `website-content-model-v1.1.0` (`Structured_RandomForest`, dataset v5.1.0: 4,270 train / 1,829 val / 6,099 test)
   - `website-content-model-v1.2.0` (`Hybrid_URL_Content_Structured_LR`, dataset v5.1.0)
3. **Email, Message & OCR Models**:
   - `email-model-v1.0.0` (`TFIDF_LinearSVM`, dataset v2.2.0), `email-model-v2.0.0` (`TFIDF_LogisticRegression_Baseline`, dataset v2.3.0)
   - `message-model-v1.0.0` (`Hybrid_WordCharTFIDF_Structured_LinearSVM`, dataset v4.0.0-alpha)
   - `ocr-scam-model-v1.0.0` (`CharTFIDF_LinearSVM`, dataset v4.0.0-alpha: 80 train / 16 val / 17 test, uncalibrated)

### 1.3 Inference Service & Feature Extractors
- **Shadow Inference Service**: `ml/shadow_service/app.py` (FastAPI, SHA-256 verified against `registry.json`, bearer-authenticated, rate-limited, no live URL fetching; allowlists `ALLOWED_URL_MODELS` and `ALLOWED_WEBSITE_MODELS` in `ml/shadow_service/contract.py`).
- **Feature Extractors**:
  - URL v1/v2: `ml/url_model/feature_extraction.py` (`url-feat-v1.0.0`, 16 structured features + TF-IDF)
  - URL Phase 9 / 9.2 / 9.3: `ml/phase9/features.py`, `features_v3_1.py` (27 structured features), `features_v3_2.py` (`Phase9_3UrlFeaturizer`)
  - Website v5 / v5.1: `ml/website_model/features.py`, `features_v5_1.py`

---

## 2. Task Separation & Probability/Confidence/Score Mapping

- **Task Separation**: `url`, `website_content`, `email`, `message`, and `ocr` have distinct datasets, feature pipelines, artifacts, and registry entries. Website HTML features are isolated in `ml/website_model/`, URL lexical features in `ml/url_model/` and `ml/phase9/`, and email/SMS text in `ml/datasets/splits_v2/` and `splits_v4/`.
- **Probability vs. Confidence vs. Verdict (`detectionEngine.ts`, `inspect-website/index.ts`, `calibrate.py`)**:
  - Raw model probability / calibrated probability (`model_probability`) is stored separately from deterministic `risk_score` (0–100) and `detection_confidence` (`is_fallback_confidence: true` when using legacy `0.7` fallback, `confidence_calibration_status` tracked explicitly).
  - **Severity Floor Guarantee**: Deterministic `HIGH`/`CRITICAL` rule findings cannot be downgraded by ML or AI. Candidate models (`production_active: false`) never alter user verdicts.

---

## 3. Historical Validation Reports & Known Contamination (Phases 5, 9, 10)

1. **URL Holdout Benchmark (`ml/reports/url_holdout_validation_report.md`)**: Pure char-TFIDF ML alone scored **46.43%** on 28 untouched URLs (missing `paypa1.com`, `xn--pple-43d.com`), whereas the Hybrid Engine reached **82.14%** via deterministic rules.
2. **Phase 5.10 (`ml/reports/phase5_10_final_assessment.md`)**: Status `PARTIALLY VERIFIED`. Staging bridge not provisioned; insufficient ground-truth volume (`>= 3,000` confirmed legitimate domains required for `<= 0.10%` FPR target).
3. **Phase 9 (`PHASE9_FINAL_ASSESSMENT.md`)**: Status `VALIDATION_PASSED_SHADOW_ONLY`. Built PSL-deduplicated dataset (`scamshield-intelligence/`), trained `url-model-v3.0.0-shadow` (`8,644` train / `1,735` cal / `1,957` test), `0 / 888` test FPR (`95% Wilson CI [0.00%, 0.4307%]`), `5 / 1,069` FN (`0.47%` FNR).
4. **Phase 9.6 Contamination Register (`PHASE9_6_CONTAMINATION_REGISTER.md`)**:
   - Identified and quarantined **`1,960`** historical records:
     - `tailwindcss.com` (train/cal domain overlap)
     - `https://signincorrect.framer.website/` (train/test overlap + indirect test feedback)
     - `caixa.seuapoioempresarial.com`, `www.slp.gdmaoka.com`, `www.wlu.gdmaoka.com`, `ra-krxu.vercel.app` (indirect test-set feedback from Phase 9.1/9.2 FN inspection)
     - `netlify.app` (`nuxt-content-docs.netlify.app`) and `framer.website` (`creative-studio.framer.website`) provider-suffix overlap in `paas16`
     - All **`1,957`** `phase9_test_idx` URLs retired to `historical_exploratory_only` and excluded from `locked_final_test.csv`.
5. **Phase 9.7 (`PHASE9_7_FINAL_ASSESSMENT.md`)**: Status `INDEPENDENT_DATA_EXPANSION_BLOCKED`. After quarantining the retired `1,957` historical test URLs, `scamshield-intelligence/phase9_6/locked_final_test.csv` contains only **`30`** uncontaminated real-world URLs (`20` `LIKELY_LEGITIMATE`, `10` `CONFIRMED_MALICIOUS`), which is **`3,820`** legitimate samples short of the `>= 3,840` needed to bound FPR `<= 0.10%`.
6. **Phase 10.17–10.19**: Fixed website inspection completeness semantics (`UNVERIFIED_INCOMPLETE` vs `COMPLETE`), investigated `hdhub4u.cl` false negative, and fixed executable download scoring consistency locally (`inspect-website` hosted v18 unchanged).

---

## 4. Working-Tree State at Baseline
- Current commit: `2864c3bb1fba3a7eb3a082ace063fbc790e2cbe7`.
- Working tree contains prior local dashboard, extension, edge-function, and `ml/` changes from Phases 5–10 (no production deployment or model activation performed).
