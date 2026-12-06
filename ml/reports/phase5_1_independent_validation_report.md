# ScamShield Phase 5.1 — Independent Validation Report

**Date:** 2026-11-26  
**Model Version:** `website-content-model-v1.1.0` (`production_active: false`)  
**Evaluation Source:** `ml/reports/phase5_1_website_eval.json`

---

## 1. Untouched Independent Test Set Metrics (`n = 6,099`)

- **Accuracy:** `0.9966`
- **Macro Precision:** `0.7981`
- **Macro Recall:** `0.8312`
- **Macro F1:** `0.8128`
- **Per-Class Metrics:**
  - `legitimate` (`n=3,134`): Precision `0.9955`, Recall `0.9994`, F1 `0.9975`
  - `phishing` (`n=2,961`): Precision `0.9986`, Recall `0.9943`, F1 `0.9964`
  - `scam` (`n=4`): Precision `0.4000`, Recall `0.5000`, F1 `0.4444`
- **FPR:** `0.000638` (`2 / 3,134` legitimate pages; **95% Wilson CI:** `[0.000175, 0.002324]`)
- **FNR:** `0.004722` (`14 / 2,965` malicious pages)
- **ROC-AUC:** `0.9983`
- **PR-AUC:** `0.9979`
- **Calibration:** Brier score `0.0057`, ECE `0.0024`, NLL `0.0361`
- **Inference Latency:** `0.0256 ms/sample`
- **Model Size:** `0.1206 MB` (`126,471 bytes`)

### Confusion Matrix (`labels: [legitimate, phishing, scam]`)

| True \ Pred | legitimate | phishing | scam |
|---|---:|---:|---:|
| **legitimate** | 3,132 | 2 | 0 |
| **phishing** | 14 | 2,944 | 3 |
| **scam** | 0 | 2 | 2 |

---

## 2. Temporal Generalization Check

- Evaluated on `5` chronologically latest human-reviewed URLs (`reviewed_at = 2026-10-31T21:00:00Z`) from `verified_samples.json`:
  - **Accuracy:** `1.0` (`5/5`)

---

## 3. Statistical & Data Readiness Assessment

- On the `3,134` independent legitimate test URLs, the point estimate FPR is `0.0638%` (`2/3,134`), with a **95% Wilson upper confidence bound of `0.2324%`** (`> 0.10%`).
- More importantly, `3,113` of those `3,134` legitimate test examples are URL-only (`tranco_top_1m`) without crawled HTML bodies, and only `17` legitimate test examples have HTML+DOM bodies (`0/17` FP).
- **Final Phase 5.1 Status:** **`SHADOW TEST READY`** (and **`NEEDS MORE DATA`** for full live-crawled HTML+DOM `FPR <= 0.10%` certification). Ready for shadow-mode logging alongside production rules; **not** ready for production activation.
