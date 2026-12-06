# ScamShield Phase 5.1 — Model Comparison Report

**Date:** 2026-11-26  
**Experiment Script:** `ml/website_model/train_and_evaluate_v5_1.py`  
**Candidate Artifact:** `website-content-model-v1.1.0` (`production_active: false`)

---

## 1. Feature Engineering & Task Isolation

- `ml/website_model/features_v5_1.py` (`preprocessing_version: website-prep-v1.1.0`) keeps URL, email, and website-content classifiers separate and preserves Phase 5 `features.py` untouched.
- Combines URL character n-grams (`char_wb`, 3–5), title+body word n-grams (`1–2`), and `24` structured features (`14` DOM/content features + `10` URL/domain structural features).
- **Transformer Assessment:** A heavy transformer was **not** justified here because `Structured_RandomForest` and `Hybrid_URL_Content_Structured_LR` achieve `>99.6%` accuracy and `0.9983` ROC-AUC at `0.0256 ms/sample` (`0.1206 MB`), fitting Chrome extension and Edge Function latency budgets.

---

## 2. Validation Model Comparison (Thresholds Tuned on Validation Only)

| Model Family | Calibration | Tuned Threat Threshold | Val Accuracy | Val Macro F1 | Val FPR @ Tuned Thr | Train Time (s) |
|---|---|---:|---:|---:|---:|---:|
| **`Structured_RandomForest` (Selected)** | Isotonic | `0.65` | `0.9995` | `0.9995` | `0.0000` | `0.2635` |
| `Hybrid_URL_Content_Structured_LR` | Isotonic | `0.50` | `0.9995` | `0.9995` | `0.0010` | `0.1944` |
| `Structured_HistGradientBoosting` | Isotonic | `0.60` | `0.9940` | `0.9940` | `0.0062` | `0.3828` |
| `TFIDF_LogisticRegression` | Isotonic | `0.55` | `0.9863` | `0.9863` | `0.0082` | `0.1098` |
| `TFIDF_LinearSVM` | Isotonic | `0.60` | `0.9902` | `0.6603` | `0.0051` | `0.0513` |

---

## 3. Selection Trade-Off Observation

- `Structured_RandomForest` won validation tie-breaking (`val_fpr_at_tuned_thr = 0.0` vs `0.001` for `Hybrid_URL_Content_Structured_LR`).
- However, `Structured_RandomForest` relies solely on the 24 structured URL/DOM features (ignoring raw TF-IDF n-grams), and the `scam` class had only `2` training samples vs `2,349` `phishing` samples, which lowered `scam` per-class F1 (`0.4444`) and overall `macro_f1` (`0.8128`).
