# ScamShield — Phases 4, 5 & 6: Baseline Comparison, Training & Calibration Report

**Date:** 2026-12-06  
**Candidate Artifact (Scratch, Non-Production):** `url_model_v3_2_1_repro_candidate.joblib`  
**Artifact SHA-256:** `72b84914800e8fbe7cff9265991e0b92d87e4c2d2f06378bf83f1414fe46ad81` (`149,810` bytes)  
**Environment:** Python `3.14.6`, `scikit-learn 1.9.1`, `numpy 2.4.6`, `joblib 1.6.0`, `seed=42`

---

## 1. Phase 4 — Baseline Model Comparison (`dev_val.csv`, `N = 1,605`: `782` legit / `823` mal)

| Model | TP | FP | TN | FN | Precision | Recall | Spec | F1 | FPR | FNR | ROC-AUC | PR-AUC | Brier | ECE | Latency (ms/url) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `LogReg_Hybrid_C1.0` | 819 | 1 | 781 | 4 | 0.9988 | 0.9951 | 0.9987 | 0.9970 | 0.0013 | 0.0049 | 0.9997 | 0.9997 | 0.0031 | 0.0032 | 0.0007 |
| `LogReg_Hybrid_C2.0` | 819 | 2 | 780 | 4 | 0.9976 | 0.9951 | 0.9974 | 0.9964 | 0.0026 | 0.0049 | 0.9998 | 0.9998 | 0.0031 | 0.0018 | 0.0006 |
| `RandomForest_Struct27` | 818 | 1 | 781 | 5 | 0.9988 | 0.9939 | 0.9987 | 0.9963 | 0.0013 | 0.0061 | 1.0000 | 1.0000 | 0.0023 | 0.0053 | 0.0464 |
| `HistGradientBoosting_Struct27` | 818 | 1 | 781 | 5 | 0.9988 | 0.9939 | 0.9987 | 0.9963 | 0.0013 | 0.0061 | 0.9996 | 0.9997 | 0.0033 | 0.0032 | 0.0075 |
| `existing_url-model-v3.0.0-shadow` | 820 | 2 | 780 | 3 | 0.9976 | 0.9964 | 0.9974 | 0.9970 | 0.0026 | 0.0036 | 0.9998 | 0.9998 | 0.0025 | 0.0026 | 0.2711 |
| `existing_url-model-v3.1.0-shadow` | 820 | 2 | 780 | 3 | 0.9976 | 0.9964 | 0.9974 | 0.9970 | 0.0026 | 0.0036 | 0.9998 | 0.9998 | 0.0025 | 0.0038 | 0.3239 |
| `existing_url-model-v3.2.0-shadow` | 820 | 0 | 782 | 3 | 1.0000 | 0.9964 | 1.0000 | 0.9982 | 0.0000 | 0.0036 | 0.9999 | 0.9999 | 0.0023 | 0.0035 | 0.3354 |

---

## 2. Phase 5 — Reproducible Training Summary
- **Training Split**: `scamshield-intelligence/phase9_6/train.csv` (`7,132` rows, SHA-256 `6173d38f0ef5a946b3d1417d6d7903a03e0d16ee0f4ce5c5787634ca8e03b910`).
- **Validation Split**: `scamshield-intelligence/phase9_6/dev_val.csv` (`1,605` rows).
- **Calibration Split**: `scamshield-intelligence/phase9_6/calibration.csv` (`1,395` rows).
- **Architecture & Hyperparameters**: `Phase9_3UrlFeaturizer(max_features=3500)` + `LogisticRegression(C=1.5, max_iter=1000, random_state=42)` + Platt Sigmoid Calibration (`LogisticRegression(C=1.0, random_state=42)`).
- **Command**: `python C:\Users\shekh\.gemini\antigravity\brain\44f680f2-7d76-4001-a05c-b13269c69e1d\scratch\phase5_6_7_train_cal_eval.py`
- **Locked Test Isolation**: `locked_final_test.csv` and `provider_heldout_eval.csv` were never accessed during fitting, hyperparameter choice, or calibration.

---

## 3. Phase 6 — Calibration & Conservative Decision Policy

### 3.1 Calibration Comparison (`dev_val.csv`, `N = 1,605`)
| Method | FP | FN | FPR (`95% Wilson CI`) | FNR (`95% Wilson CI`) | Brier | ECE |
|---|---:|---:|---|---|---:|---:|
| Raw Uncalibrated | 2 | 4 | 0.0026 `[0.0007, 0.0093]` | 0.0049 `[0.0019, 0.0124]` | 0.003194 | 0.002503 |
| Platt Sigmoid | 1 | 4 | 0.0013 `[0.0002, 0.0072]` | 0.0049 `[0.0019, 0.0124]` | 0.003344 | 0.012161 |
| Isotonic Regression | 2 | 4 | 0.0026 `[0.0007, 0.0093]` | 0.0049 `[0.0019, 0.0124]` | 0.003134 | 0.002443 |

- Platt Sigmoid reduced `dev_val` FPs from `2` to `1` (`0.13%` FPR), though on out-of-distribution `locked_final_test.csv` (`N=30`) ECE rose to `0.1239` (see Phase 7), demonstrating that **in-distribution calibration does not guarantee out-of-distribution calibration**.

### 3.2 Conservative Three-Outcome Decision Policy
1. **High-Confidence Malicious Evidence**: Deterministic `HIGH`/`CRITICAL` rule findings (Severity Floor Guarantee) OR corroborated high-risk evidence. Unvalidated ML alone cannot issue a `CRITICAL` verdict.
2. **Low-Risk / Legitimate Evidence**: Complete static inspection with no deterministic threat indicators and low calibrated risk.
3. **Uncertain / Insufficient Evidence (`UNVERIFIED_INCOMPLETE` / `UNABLE TO INSPECT`)**: Incomplete fetches, timeouts, CAPTCHAs, or conflicting signals never default to `SAFE`.
