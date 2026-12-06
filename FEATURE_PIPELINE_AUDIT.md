# ScamShield — Phase 3: Feature Engineering Audit

**Date:** 2026-12-06  
**Audited Pipeline:** `ml/phase9/features_v3_2.py` (`Phase9_3UrlFeaturizer`, `url-feat-v3.2.0`) & `ml/phase9/features_v3_1.py` (`extract_v3_1_structured_features`)

---

## 1. Task Separation Verification
- **URL Detection (`ml/url_model/`, `ml/phase9/`)**: Uses strictly URL string features (`3,500` context-aware `char_wb` n-gram TF-IDF + `27` structured lexical/PaaS-interaction features = `3,527` total). No HTML/DOM or email-body features are mixed in.
- **Website Detection (`ml/website_model/features_v5_1.py`)**: Uses URL char TF-IDF, title+body word TF-IDF, and `24` DOM/HTML+URL structured features (external form actions, password inputs, scripts, iframes, download links).
- **Email / Message / OCR Detection (`ml/training/`, `ml/datasets/splits_v2/`, `splits_v4/`)**: Separate text/email TF-IDF + structured pipelines; never mixed with website HTML.

---

## 2. URL Feature Schema (`url-feat-v3.2.0`, 27 Structured + 3,500 TF-IDF)
All 27 structured features are `float64` normalized with `StandardScaler` (fit on `train.csv` only):
1–22 (`extract_v2_structured_features`): `url_length`, `host_length`, `path_length`, `query_length`, `subdomain_count`, `is_https`, `is_ip_host`, `is_punycode`, `is_risky_tld`, `hyphen_count_host`, `dot_count_host`, `digit_ratio_url`, `special_char_count`, `has_at_symbol`, `suspicious_token_hits`, `host_entropy`, plus 6 additional lexical/path/query ratios (`path_depth`, `query_param_count`, `brand_keyword_hits`, `brand_domain_mismatch`, `has_shortener`, `non_standard_port`).
23–27 (`extract_v3_1_structured_features`):
- `intl_brand_in_subdomain` (`float` 0/1): Brand keyword in subdomain while absent from registrable domain label.
- `suspicious_sub_hit` (`float` 0/1): Security/auth lure token (`signin`, `login`, `verify`, `kyc`, `oauth`, etc.) in subdomain.
- `paas_suspicious_sub` (`float` 0/1): Interaction `is_paas AND (suspicious_sub_hit OR intl_brand_in_subdomain)`.
- `paas_random_hyphen` (`float` 0/1): Interaction `is_paas AND ^[a-z]{1,4}-[a-z0-9]{3,6}$`.
- `has_external_redirect_param` (`float` 0/1): `next=http`, `redirect=http`, or `url=http` in query string.
- **Context-Aware TF-IDF (`context_aware_url_text`)**: Strips query string and replaces known multi-tenant PaaS suffix (e.g., `.vercel.app`) with `.paas` so `char_wb` (3–5) evaluates tenant + path rather than memorizing hosting providers as malicious.
- **Missing / Invalid Input Behavior**: Empty or malformed URLs return `[0.0] * 27` and `""` text without raising exceptions.

---

## 3. Training vs. Inference Parity Check
- Tested `url_model_url-model-v3.2.0-shadow.joblib` `featurizer.transform` across batch vs. single-sample inference on 8 diverse inputs (`example.com`, `jiomart.com`, `account.uipath.com`, `xn--pple-43d.com`, `192.168.1.50`, `bit.ly`, `ra-krxu.vercel.app`, `""`).
- **Observed Maximum Element-Wise Absolute Difference:** `0.0` (exact parity).
- **Gate Result:** `PASS` — zero training/inference feature mismatch.
