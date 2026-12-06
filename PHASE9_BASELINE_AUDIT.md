# ScamShield Phase 9 — Baseline Repository & Model Audit

**Audit Date:** 2026-12-04  
**Scope:** Complete read-only audit of existing ScamShield models, datasets, feature pipelines, calibration, hybrid engine, and shadow evaluation prior to Phase 9 dataset/model work.

---

## 1. Existing Models Inventory & Readiness Status

All candidate Python models in `ml/artifacts/registry.json` have `active_version: null` and `production_active: false` (shadow/offline evaluation only). All offline extension JSON models (`extension/models/*.json`) have `is_production_ready: false` and `activation_status: "disabled_insufficient_sample_size"`.

| Model / Artifact | Task | Type | Version / Dataset | Split Sizes | Key Baseline Metrics & Known Issues |
|---|---|---|---|---|---|
| `extension/models/url_classifier.json` | `url` (offline JS) | `LogisticRegression_CharTfidf` | `2.1.0` | 29 train / 7 test | `57.14%` acc, `0.5179` macro F1. Overfits on OAuth/login n-grams (`login`, `code`, `%2f`); caused `https://account.uipath.com` false positive when `allowExperimental: true`. Now gated to shadow-only. |
| `extension/models/text_email_classifier.json` | `text_email` (offline JS) | `LogisticRegression_CharTfidf` | `2.1.0` | 17 train / 6 test | `50.0%` acc, `0.3667` macro F1. Guarded against `context === "webpage"`. |
| `extension/models/payment_classifier.json` | `payment` (offline JS) | `LogisticRegression_CharTfidf` | `2.1.0` | 13 train / 5 test | `40.0%` acc, `0.1905` macro F1. |
| `url-model-v1.0.0` (`ml/url_model/`) | `url` | `Structured_RandomForest` (`isotonic`) | `2.2.0` (`url-feat-v1.0.0`) | 8,635 train / 1,850 val | `0.21%` val FPR (`url_model_evaluation.md`), but **Phase 5.7**: `0.383%` FPR on `splits_v5_1`, **`64.7%` FPR on HTML+DOM URLs**, `10/16` FPs on `REGRESSION_32_CASES` (`SHADOW ONLY`). |
| `url-model-v2.0.0` (`ml/url_model/`) | `url` | `Structured_HistGradientBoosting` (`isotonic`) | `2.3.0` (`url-feat-v1.0.0`) | 2,399 train / 514 val / 517 test | `99.81%` acc, `0.39%` val FPR (exceeds `<= 0.10%` target). |
| `website-content-model-v1.0.0` | `website_content` | `Hybrid_TFIDF_Structured_LR` | `5.0.0-alpha` | 20 train / 6 val / 6 test | `83.33%` acc, `uncalibrated` (`alpha` prototype). |
| `website-content-model-v1.1.0` | `website_content` | `Structured_RandomForest` (`isotonic`) | `5.1.0` (`website-prep-v1.1.0`) | 4,270 train / 1,829 val / 6,099 test | **Phase 5.7**: `99.59%` URL-only test distribution; `0.160%` FPR @0.50, 95% Wilson UCB `0.232% > 0.10%`, `6/16` FPs & `3/16` FNs on `REGRESSION_32_CASES` (`NEEDS MORE DATA`). |
| `website-content-model-v1.2.0` | `website_content` | `Hybrid_URL_Content_Structured_LR` (`isotonic`) | `5.1.0` (`website-prep-v1.1.0`) | 4,270 train / 1,829 val / 6,099 test | **Phase 5.7**: `0.1914%` FPR @0.50, `5/16` reg FPs (Paytm, Razorpay, OAuth, India Post, MIT OCW) (`NEEDS MORE DATA`). |
| `email-model-v1.0.0` / `v2.0.0` | `email` | `TFIDF_LinearSVM` / `LR` (`isotonic`) | `2.2.0` / `2.3.0` | 9,185 / 6,243 train | `val_fpr_legitimate: 1.67%` (v1) / `2.61%` (v2). |
| `message-model-v1.0.0` | `message` | `Hybrid_WordCharTFIDF_Structured_LinearSVM` | `4.0.0-alpha` | 3,709 train / 794 val / 794 test | `98.11%` acc, `0.44%` val FPR. |

---

## 2. Feature Extraction, Calibration & Hybrid Engine Audit

1. **URL Feature Extraction (`ml/url_model/feature_extraction.py`, `url-feat-v1.0.0`)**:
   - Combines 16 structured lexical features (`url_length`, `host_length`, `path_length`, `query_length`, `subdomain_count`, `is_https`, `is_ip_host`, `is_punycode`, `is_risky_tld`, `hyphen_count_host`, `dot_count_host`, `digit_ratio_url`, `special_char_count`, `has_at_symbol`, `suspicious_token_hits`, `host_entropy`) with `char_wb` 3–5 TF-IDF (`max_features=3000`).
   - **Root Defect:** `suspicious_token_hits` counts `"login"`, `"account"`, `"signin"`, `"verify"`, `"secure"`, `"confirm"` anywhere in the URL, and `char_wb` TF-IDF vectorizes raw query strings (`?state=...&redirect_uri=...`). Because `legitimate_urls.json` (6,000 Tranco-derived URLs) under-represents legitimate OAuth, login, checkout, support, and deep-query URLs, any real login/OAuth URL (e.g., `account.uipath.com/u/login?...`, `accounts.google.com/o/oauth2/...`) looks statistically identical to phishing!
2. **Website Feature Extraction (`ml/website_model/features_v5_1.py`, `website-prep-v1.1.0`)**:
   - 24 structured features (14 DOM/content + 10 URL/domain) + URL `char_wb` TF-IDF + Title/Body word TF-IDF.
   - **Root Defect:** `splits_v5_1` is `99.59%` URL-only without realistic HTML/DOM hard negatives (login forms on legitimate portals, payment buttons on Razorpay/Paytm, government/education portals), causing `6/16` (`v1.1.0`) and `5/16` (`v1.2.0`) false positives on `REGRESSION_32_CASES`.
3. **Hybrid Detection Engine (`extension/rules.js`, `extension/background.js`, `supabase/functions/_shared/detectionEngine.ts`)**:
   - Deterministic rules (`analyzeUrl`, `analyzeText`, `analyzeEmail`, `analyzeUpi`) remain production-authoritative (`0` FPs, `0` FNs on Phase 5.7 & Phase 7.5 suites).
   - `background.js` enforces deterministic authority for blocking (`should_block` requires `HIGH`/`CRITICAL` deterministic evidence).
4. **Calibration & Inspection Completeness (`ml/calibration/calibrate.py`, Phase 5.10)**:
   - `inspect-website` (`supabase/functions/inspect-website/index.ts`) separates `risk_score`, `detection_confidence`, `model_probability`, `confidence_calibration_status`, and `inspection_completeness` (`complete`, `partial`, `incomplete`, `failed`).
   - Uncertain/challenge/JS-only inspections never produce a `SAFE` verdict.
5. **Existing Regression & Shadow Infrastructure**:
   - `tests/phase7_5_frr_regression.test.js` (`0%` FRR on 15 website / 6 email / 6 message / 4 payment fixtures), `tests/uipath_false_positive_regression.test.js` (`4/4` pass), `ml/website_model/shadow_pipeline.py` (PII redaction, grouped domain splits, shadow evaluation).

---

## 3. Baseline Audit Conclusions

- **Primary FP Driver:** Legitimate domain/URL training data lacks representative hard-legitimate URLs (official login/OAuth, password reset, checkout/payment, support, developer docs, government/education, long query parameters) while `phishing_urls.json` is rich in login/account/query URLs.
- **Target Gap:** Baseline URL/website models sit at `0.19%–0.39%` validation FPR (and `31%–62.5%` on the 16-case hard-negative regression suite), above the **`<= 0.10%`** FPR target.
- **Next Steps:** Build `scamshield-intelligence/` with verified, provenance-tracked, PSL-deduplicated legitimate & malicious datasets across all 12 legitimate categories, enforce strict contamination control and domain-grouped splits, train/calibrate shadow-only candidate URL & website models, and measure FPR/FNR with Wilson confidence intervals.
