# ScamShield Phase 5.2 — Independent Model Performance Review

**Date:** 2026-11-26  
**Reviewed Model:** `website-content-model-v1.1.0` (`Structured_RandomForest`, `production_active: false`)  
**Evaluation Source:** `ml/reports/phase5_1_website_eval.json`

---

## 1. Root Cause of `macro_f1 = 0.8128` Despite `99.66%` Accuracy

Overall accuracy (`0.9966`) is dominated by the `6,095` `legitimate` (`3,134`) and `phishing` (`2,961`) test examples, masking severe class imbalance on `scam`:

| Class | Train Support | Val Support | Test Support | Test Precision | Test Recall | Test F1 |
|---|---:|---:|---:|---:|---:|---:|
| **legitimate** | 1,919 | 975 | 3,134 | `0.9955` | `0.9994` | `0.9975` |
| **phishing** | 2,349 | 854 | 2,961 | `0.9986` | `0.9943` | `0.9964` |
| **scam** | **2** | **0** | **4** | `0.4000` | `0.5000` | **`0.4444`** |

1. **Why `scam` has only 2 training examples:** `phishing_urls.json` contributed `6,300` `phishing` URLs, while `CURATED_HTML_CORPUS` contained only `6` `scam` domains total. Non-stratified `group_split` placed `2` `scam` domains in `train`, `0` in `validation`, and `4` in `test`.
2. **Validation blind spot:** Because `validation` had `0` `scam` samples, `Structured_RandomForest` achieved `val_macro_f1 = 0.9995` without ever being tested on `scam` discrimination, and completely ignored TF-IDF text/URL n-grams.

---

## 2. Full Metrics Summary (`n = 6,099` Independent Test Set)

- **Accuracy:** `0.9966` | **Macro F1:** `0.8128`
- **FPR:** `0.0638%` (`2/3,134`; **95% Wilson CI:** `[0.0175%, 0.2324%]`)
- **FNR:** `0.4722%` (`14/2,965`: 14 `phishing` misclassified as `legitimate`, e.g., `https://test-01-test-6.lol/`, `https://is.gd/Ps6zYQ`, `https://msnconfirmaciones.wasmer.app/`, `https://eastlink.addlif.com/`, `https://www.slp.gdmaoka.com/`)
- **ROC-AUC:** `0.9983` | **PR-AUC:** `0.9979`
- **Calibration:** Brier `0.0057`, ECE `0.0024`, NLL `0.0361`
- **Latency:** `0.0256 ms/sample` | **Model Size:** `0.1206 MB`
- **HTML/DOM Coverage in Test Set:** `25 / 6,099` (`0.41%` — the remaining `6,074` are URL-only records without fetched HTML).
