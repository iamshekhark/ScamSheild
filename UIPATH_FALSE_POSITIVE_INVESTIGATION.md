# ScamShield — UiPath False Positive Investigation

**Target URL:** `https://account.uipath.com` (and OAuth/OIDC login path/query)
**Observed Alert:** `CRITICAL (85/100)`, Indicator: `ML_CLASSIFICATION_ALERT`, Class: `phishing`, Confidence: `99%`, Matched features: `195`
**Final Status:** `CONFIRMED_FALSE_POSITIVE`

---

## 1. End-to-End Detection Flow Trace (Phase 1)

1. **URL Normalization & Hostname Extraction:**
   - `extension/background.js` (`normalizeGuardUrl`) strips `#hash` only, preserving scheme, hostname, path, and query string.
   - `extension/rules.js` (`analyzeUrl`) parses `new URL(...)`, extracts `hostname = "account.uipath.com"`, and runs deterministic URL heuristics. `analyzeUrl` returns `[]` (0 deterministic violations) for `https://account.uipath.com` and `https://account.uipath.com/u/login?...`.
2. **Registrable-Domain Calculation:**
   - `extension/rules.js` (`isKnownOfficialHost`) checks only a static 17-brand list (`BRANDS`), which does not include `uipath.com`. Additionally, `isKnownOfficialHost` is only evaluated inside `combineWithMl` *after* ML inference has already run.
3. **URL Model Invocation & Model Version:**
   - `extension/background.js` calls `ScamEngine.scanUrl(rawUrl, { allowExperimental: prefs.experimental_ml === true })`.
   - `ScamEngine.scanUrl` calls `combineWithMl("url", url, analyzeUrl(url), options)` -> `ScamML.predict("url", ...)` (`extension/ml_inference.js`).
   - Model artifact: `extension/models/url_classifier.json` (`model_version: "2.1.0"`, `LogisticRegression_CharTfidf`, `activation_status: "disabled_insufficient_sample_size"`, `is_production_ready: false`, trained on **29** samples / **7** test samples, **57.14%** accuracy per `extension/models/model_manifest.json`).
4. **Feature Extraction & Matched Features:**
   - `extension/ml_inference.js` (`featurize` -> `extractCharWbNgrams`) extracts `char_wb` 3–5 character n-grams over the **entire raw URL** (vocab size: 2,800).
   - Bare `https://account.uipath.com` matches **43** features (`legitimate`, 61.4%).
   - Adding an Auth0/OIDC login path and query string (`/u/login?state=...&protocol=oauth2&audience=...&redirect_uri=...&scope=...&response_type=code&code_challenge=...`) inflates matched n-grams to **144–195+** features dominated by `%2f`, `cod`, `ode`, `%20`, `login`, `ogin`, `gin`, causing `url_classifier.json` to predict `phishing` at **97.5%–99%**.
5. **Probability & Calibration Status:**
   - `url_classifier.json` uses `temperature_scaling` with `temperature: 0.7315` (< 1.0, sharpening logits) and `max_confidence_cap: 0.98`.
   - `ml_inference.js` returned raw uncapped `confidence: maxProb` alongside capped `model_confidence`, and `rules.js` formatted `Math.round(mlResult.confidence * 100)%` (producing `99%` instead of capped `98%`).
6. **Hybrid Score Aggregation & Severity Mapping:**
   - `rules.js` (`combineWithMl`) mapped `phishing` with `confidence >= 0.85` to `severity: "CRITICAL"`, injecting `ML_CLASSIFICATION_ALERT`.
   - `calculateRisk` adds `+85` for `CRITICAL` -> `risk_score: 85`, `risk_level: "CRITICAL"`.
   - `background.js` (`mergeLayeredResults`) kept `should_block = false` (`ML_` is not deterministic) but failed to downgrade `combinedLevel` when `hasAnyDeterministic === false`.
7. **Frontend Alert Rendering:**
   - `popup.js` rendered `85/100 CRITICAL` and `ML_CLASSIFICATION_ALERT` (`"Machine learning model flagged url as [phishing] with 99% confidence. (195 matched features)"`).

---

## 2. Domain Investigation (Phase 2)

- `account.uipath.com` is a subdomain of `uipath.com` (official UiPath identity/Auth0 portal).
- Deterministic URL checks (`analyzeUrl`) found **0** malicious indicators (valid HTTPS, standard `.com` TLD, no punycode, no userinfo spoofing, no IP host, no suspicious path keywords).
- No live network/TLS probing or credential interaction was performed (local/fixture investigation only).
- The false positive was caused by **overfitting in the 29-sample `char_wb` URL model** on generic OAuth/login n-grams (`login`, `code`, `%2f`, `%20`) combined with **unvalidated experimental ML score mutation**.

---

## 3. Controlled Reproduction Matrix (Phase 3, Pre-Fix vs Post-Fix)

| Test Case | Model Version | Deterministic Evidence | Pre-Fix ML (`allowExperimental: true`) | Pre-Fix Hybrid Verdict | Post-Fix Verdict (`allowExperimental: true`) |
|---|---|---|---|---|---|
| `https://uipath.com` | `2.1.0` | `[]` | `legitimate` (98.0%, 25 feats) | `0 / SAFE` | `0 / SAFE` (`ml shadow`) |
| `https://www.uipath.com` | `2.1.0` | `[]` | `legitimate` (70.7%, 34 feats) | `0 / SAFE` | `0 / SAFE` (`ml shadow`) |
| `https://account.uipath.com` | `2.1.0` | `[]` | `legitimate` (61.4%, 43 feats) | `0 / SAFE` | `0 / SAFE` (`ml shadow`) |
| `https://account.uipath.com/u/login` | `2.1.0` | `[]` | `phishing` (74.6%, 56 feats) | `65 / HIGH` (`ML_CLASSIFICATION_ALERT`) | `0 / SAFE` (`ml shadow`) |
| `https://account.uipath.com/u/login?state=...&redirect_uri=...&code_challenge=...` | `2.1.0` | `[]` | `phishing` (97.5%–99%, 144–195 feats) | `85 / CRITICAL` (`ML_CLASSIFICATION_ALERT`) | `0 / SAFE` (`ml shadow`, 56 feats on path-only) |
| `https://uipath-login.example` | `2.1.0` | `[]` | `legitimate` (84.2%, 33 feats) | `0 / SAFE` | `0 / SAFE` (`ml shadow`) |
| `https://uipath-login.example/verify` | `2.1.0` | `SUSPICIOUS_KEYWORD` (`LOW`) | — | `8 / LOW` | `8 / LOW` (`SUSPICIOUS_KEYWORD`) |
| `http://sbi-reward-points-claim.xyz/update-kyc` (known phishing fixture) | `2.1.0` | 6 deterministic rules (`HTTP`, `.xyz`, hyphens, 2x `BRAND_IMPERSONATION`, `update-kyc`) | `phishing` (99.1%, 30 feats) | `100 / CRITICAL` | `100 / CRITICAL` (all 6 deterministic rules preserved) |
