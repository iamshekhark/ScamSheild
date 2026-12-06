# ScamShield — YouTube Legitimate Classification Confidence Audit

**Date:** 2026-12-06  
**Target URL:** `https://www.youtube.com/`  
**Final Status:** `NO_BUG_REPRODUCED`

---

## 1. Exact Reproduction Evidence
- **Extension Default Workflow (`ScamRules.scanUrl("https://www.youtube.com/", { allowExperimental: false })`)**:
  - `detection_method`: `"rules"` (`url_classifier.json` `v2.1.0` gated off with `activation_status: "disabled_insufficient_sample_size"`)
  - `risk_level`: `"SAFE"`, `risk_score`: `0`, `model_confidence`: `null` (not displayed).
- **Extension Experimental Workflow (`allowExperimental: true`, `extension/models/url_classifier.json` `v2.1.0`)**:
  - `predicted_class`: `"legitimate"`, `confidence`: `0.9311`, `model_confidence`: `93.1%` (`confidence_level: "high"`), `probabilities`: `{ "legitimate": 0.9311, "malicious": 0.0003, "phishing": 0.0686 }`.
- **Python Shadow Models (`ml/artifacts/`)**:
  - `url-model-v3.2.0-shadow`: `97.23%` legitimate (`p_mal = 0.027692`).
  - `url-model-v3.0.0-shadow`: `97.78%` legitimate (`p_mal = 0.022194`).
  - `url-model-v2.0.0`: `100.0%` legitimate (`cal_legit = 1.0`, `raw_legit = 0.9995`).
  - `website-content-model-v1.1.0`: `100.0%` legitimate; `website-content-model-v1.2.0`: `99.96%` legitimate (`raw_legit = 0.9764`).

---

## 2. Confidence Calculation Trace
1. **Tokenization & Vectorization (`extension/ml_inference.js`)**: `extractCharWbNgrams(cleanText, 3, 5)` -> `count * idf[idx]` -> L2 normalization.
2. **Linear Logits & Temperature Scaling**: `logits[c] = (intercepts[c] + dot(coefficients[c], x)) / 0.7315`.
3. **Softmax**: `probs[c] = exp(logits[c] - maxLogit) / sumExp`.
4. **Class Ordering Verification**: `classes = ["legitimate", "malicious", "phishing"]` (`bestClassIdx = 0` for `legitimate` -> `0.9311`). Not reversed.
5. **Confidence Formatting (`extension/popup.js:915`)**: `Confidence: ${data.model_confidence.toFixed(1)}% (${data.confidence_level})`, where `model_confidence = Math.min(maxProb, 0.98) * 100`.

---

## 3. Feature-Level & Dataset Representation Analysis
- **Matched Features on `https://www.youtube.com/`**: `42` n-grams in `url_classifier.json` (`2,800`-term vocab). Top positive `legitimate` contributors: `"ps:"`, `"s:/"`, `"tps:"`, `"ps:/"`, `"s://"` (`+0.2028` each).
- **Dataset Representation (`scamshield-intelligence/phase9_6/`)**:
  - `train.csv`: **`0`** YouTube rows; `2` video-platform rows.
  - `dev_val.csv`: **`0`** YouTube rows; `0` video-platform rows.
  - `calibration.csv`: **`1`** YouTube row (`https://youtube.com/`, `LIKELY_LEGITIMATE`); `2` video-platform rows.
  - `locked_final_test.csv`: **`0`** YouTube rows.
- **Query/Path Sensitivity**: Because `url_classifier.json` lacks YouTube watch/login training examples, `https://www.youtube.com/watch?v=dQw4w9WgXcQ` drops to `72.6%` legitimate (`phishing: 0.2737`), and `https://www.youtube.com/login` scores `phishing: 0.6480`.

---

## 4. Controlled Comparison Table (`url_classifier.json` `v2.1.0` Experimental + `v3.2.0-shadow`)

| URL | Ext `v2.1.0` Class | Ext `v2.1.0` Confidence | `v3.2.0-shadow` Cal Legit |
|---|---|---:|---:|
| `https://www.youtube.com/` | `legitimate` | `93.1%` (`high`) | `97.23%` |
| `https://youtube.com/` | `legitimate` | `98.0%` (`high`, capped) | `99.79%` |
| `https://www.google.com/` | `legitimate` | `93.8%` (`high`) | `98.78%` |
| `https://www.jiomart.com/` | `legitimate` | `88.4%` (`high`) | `97.24%` |
| `https://example.com/` | `legitimate` | `98.0%` (`high`, capped) | `99.82%` |

---

## 5. Verdict, UI Policy, Recommendations & Limitations
- **UI & Policy**: `https://www.youtube.com/` is classified `SAFE (0/100)` via deterministic rules in default mode; `model_confidence` is hidden unless experimental ML is explicitly enabled.
- **Recommended Correction**: Keep experimental ML disabled in production; expand real-world benign URL coverage for media/video platforms and query-string URLs in future dataset builds; add automated regression tests for `https://www.youtube.com/`, `/watch?v=...`, and `/login` (no unconditional YouTube/Google whitelists).
- **Limitations**: Read-only audit; live Chrome browser extension UI popup was not interactively clicked on `youtube.com` because `youtube.com` is an external origin outside the local sandbox, so reproduction was executed directly via Node.js (`extension/ml_inference.js`, `extension/rules.js`) and Python (`ml/shadow_service/app.py`, `ml/artifacts/*.joblib`).
