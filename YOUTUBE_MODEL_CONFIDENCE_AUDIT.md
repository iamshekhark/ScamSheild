# ScamShield — Model Confidence Investigation: YouTube Audit

**Date:** 2026-12-06  
**Target URL:** `https://www.youtube.com/`  
**Final Status:** `NO_BUG_REPRODUCED`  
*(The reported `52%` confidence on `https://www.youtube.com/` is not reproduced in the current codebase: default extension production mode disables experimental ML and returns `SAFE (0/100)` via rules; experimental `url_classifier.json` v2.1.0 returns `legitimate (93.1%)`; Python shadow models return `97.23%–100.0%` legitimate. However, a real dataset representation gap and `/watch?v=...` / `/login` sensitivity were observed and documented below.)*

---

## 1. Reproduction Evidence (Read-Only)
Executed directly against `extension/ml_inference.js`, `extension/rules.js`, `extension/models/url_classifier.json` (`v2.1.0`), and Python shadow artifacts (`ml/artifacts/*.joblib`):

- **Extension Default Mode (`allowExperimental: false`)**:
  - `ScamML.predict("url", "https://www.youtube.com/")`: `available: false`, `model_confidence: null`, `confidence_level: "unavailable"`, `activation_status: "disabled_insufficient_sample_size"`.
  - `ScamRules.scanUrl("https://www.youtube.com/", { allowExperimental: false })`: `detection_method: "rules"`, `risk_level: "SAFE"`, `risk_score: 0`.
- **Extension Experimental Mode (`allowExperimental: true`, `url_classifier.json` `v2.1.0`)**:
  - `https://www.youtube.com/` -> `predicted_class: "legitimate"`, `confidence: 0.9311`, `model_confidence: 93.1%` (`high`), `probabilities: { legitimate: 0.9311, malicious: 0.0003, phishing: 0.0686 }`, `feature_coverage: 42`, `ood_detected: false`.
  - `https://www.youtube.com/watch?v=dQw4w9WgXcQ` -> `predicted_class: "legitimate"`, `model_confidence: 72.6%` (`medium`), `probabilities: { legitimate: 0.7256, malicious: 0.0007, phishing: 0.2737 }`.
  - `https://www.youtube.com/login` -> `predicted_class: "phishing"`, `model_confidence: 64.8%` (`medium`), `probabilities: { legitimate: 0.3514, malicious: 0.0006, phishing: 0.6480 }` (rule risk remains `SAFE 0`).

---

## 2. Feature-Level & Parity Findings
- **Extension (`extension/ml_inference.js`)**: Lowercase -> whitespace tokenization -> `char_wb` 3–5 n-grams padded with spaces -> TF-IDF (`count * idf[idx]`) -> L2 normalization -> `logits = (dot(coef, x) + intercept) / temperature`. For `https://www.youtube.com/`, `feature_coverage = 42` (`>= min_feature_coverage = 2`); top positive legitimate n-grams are scheme tokens (`"ps:"`, `"s:/"`, `"tps:"`, `"ps:/"`, `"s://"`).
- **Python Shadow (`Phase9_3UrlFeaturizer`, `v3.2.0-shadow`)**: Context-aware `char_wb` (3–5) on `scheme://host/path` (query stripped) + 27 `StandardScaler`-normalized structured features (`max_diff = 0.0` batch vs. single-sample parity).

---

## 3. Legitimate Domain Comparison Table

| URL | Ext `v2.1.0` (`allowExp=true`) | `url-v3.2.0-shadow` (`1 - p_mal`) | `url-v3.0.0-shadow` (`1 - p_mal`) | `url-v2.0.0` (`cal_legit`) | `website-v1.2.0` (`cal_legit`) |
|---|---:|---:|---:|---:|---:|
| `https://www.youtube.com/` | `legitimate` (**93.1%**) | **97.23%** | **97.78%** | **100.00%** | **99.96%** |
| `https://youtube.com/` | `legitimate` (**98.0%** cap) | **99.79%** | **99.85%** | **100.00%** | **99.99%** |
| `https://www.google.com/` | `legitimate` (**93.8%**) | **98.78%** | **99.24%** | **100.00%** | **99.97%** |
| `https://google.com/` | `legitimate` (**98.0%** cap) | **99.91%** | **99.96%** | **100.00%** | **99.99%** |
| `https://example.com/` | `legitimate` (**98.0%** cap) | **99.82%** | **99.87%** | **100.00%** | **99.99%** |
| `https://www.jiomart.com/` | `legitimate` (**88.4%**) | **97.24%** | **97.46%** | **100.00%** | **99.96%** |

---

## 4. Calibration & Classification Policy Review
- **Class Ordering**: `url_classifier.json` uses `["legitimate", "malicious", "phishing"]` (`probabilities.legitimate = 0.9311` for `https://www.youtube.com/`). Classes are **not** inverted.
- **Calibration**: `url_classifier.json` uses temperature scaling (`T = 0.7315`, `max_confidence_cap = 0.98`, `min_feature_coverage = 2`), and remains **disabled by default** (`activation_gate.passed: false`).
- **Low-Confidence / Uncertain Policy**: In `extension/rules.js`, ML predictions `< 60%` confidence are downgraded to `LOW` severity (`if (mlResult.confidence < 0.60) severity = "LOW"`), and deterministic rules (`SAFE`, `0/100`) govern `https://www.youtube.com/`.
- **Safe Recommendation (No Whitelists)**: Keep `url_classifier.json` gated off (`disabled_insufficient_sample_size`), expand real-world benign video/media training representation (`0` YouTube rows currently in `phase9_6/train.csv` and `dev_val.csv`), and add regression tests for `https://www.youtube.com/`, `https://www.youtube.com/watch?v=...`, and `https://www.youtube.com/login` without unconditional domain whitelists.
