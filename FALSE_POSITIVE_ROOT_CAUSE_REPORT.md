# ScamShield Phase 9 — False Positive Root Cause Report

## 1. Why Existing Models Flagged Legitimate Portals
1. **Training Corpus Skew:** `ml/datasets/raw/external/legitimate_urls.json` (6,000 Tranco root URLs) lacked legitimate login, OAuth2/OIDC, checkout, support, and deep-query URLs, whereas `phishing_urls.json` was dense in `/login`, `oauth`, `account`, and query parameters.
2. **`extension/models/url_classifier.json` (`2.1.0`) + `allowExperimental`:** Trained on 29 samples (`57.14%` acc); flagged `https://account.uipath.com/u/login?state=...` as `phishing` (`97.5%–99%`, `144–195` matched `char_wb` features), inflating `risk_score` to `85/100 CRITICAL`.
3. **Baseline Python URL Models:** On the 18-case Phase 5 regression suite:
   - `url-model-v1.0.0` (`Structured_RandomForest`): **8 FP / 0 FN**
   - `url-model-v2.0.0` (`Structured_HistGradientBoosting`): **1 FP / 1 FN**
   - `url-model-v3.0.0-shadow` (`Phase9UrlFeaturizer` + `LogisticRegression` + Platt calibration): **0 FP / 0 FN**

## 2. Corrective Actions (Without Blanket Whitelisting)
- **Dataset Fix:** Added verified institutional login/OAuth, checkout, support, gov/edu, and docs URLs to `scamshield-intelligence/`.
- **Feature Fix (`ml/phase9/features.py`):** Stripped arbitrary query/hash strings from `char_wb` TF-IDF (`url_host_path_text`) and separated host/TLD/gov-edu/subdomain-spoof features from benign OAuth query parameters.
- **Runtime Guard (`extension/rules.js`, `extension/background.js`):** Unvalidated models (`is_production_ready !== true`) remain strictly shadow-only; uncorroborated ML-only `CRITICAL` verdicts cannot escalate above `MEDIUM (<= 55)` or trigger blocking.
