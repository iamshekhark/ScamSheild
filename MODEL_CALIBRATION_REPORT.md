# ScamShield Phase 9 — Model Calibration Report

**Calibration Split:** `1,735` held-out domain-grouped samples (`calibration_val`)  
**Evaluation Split:** `1,957` untouched domain-grouped samples (`independent_test`)

## 1. Calibration Method Comparison (Untouched Test Set @ 0.50)

| Method | Brier Score | ECE | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|
| Raw Uncalibrated `LogisticRegression` | `0.001542` | — | — | — |
| **Platt Scaling (`sigmoid`, selected)** | **`0.001632`** | **`0.004907`** | **`0.999998`** | **`0.999998`** |
| Isotonic Regression (`isotonic`) | Evaluated on `cal_val` | — | — | — |

## 2. Separation of Concerns
- **Risk Score** (hybrid deterministic + shadow-gated ML), **Raw Model Probability**, **Calibrated Probability** (`sigmoid_platt`), **Rule-Based Evidence**, **Threat-Intelligence Evidence**, and **Inspection Completeness** (`complete`, `partial`, `incomplete`, `failed`) remain strictly separated.
- Missing model execution or uncalibrated outputs remain explicitly unavailable (`shadow_only: true`, `active_version: null`).
