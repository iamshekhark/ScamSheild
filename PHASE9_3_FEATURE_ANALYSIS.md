# ScamShield Phase 9.3 — Context-Aware Feature Analysis

**Module:** `ml/phase9/features_v3_2.py` (`Phase9_3UrlFeaturizer`, `url-feat-v3.2.0`)

- **PaaS Suffix Neutralization (`context_aware_url_text`):** Replaces multi-tenant provider suffixes (`.vercel.app`, `.framer.website`, `.github.io`, `.netlify.app`, `.pages.dev`, `.web.app`, `.firebaseapp.com`) with `.paas` in `char_wb` TF-IDF text so character n-grams evaluate only the **tenant subdomain + path** instead of memorizing the hosting provider as malicious.
- **27 Structured Features Preserved:** Retains `intl_brand_in_subdomain`, `suspicious_sub_hit`, `paas_suspicious_sub`, `paas_random_hyphen`, and `has_external_redirect_param` without penalizing hosting-provider identity alone.
