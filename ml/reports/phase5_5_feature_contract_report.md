# ScamShield Phase 5.5 — Feature Contract Report

**Date:** 2026-11-26  
**Contract Version:** `shadow-feature-contract-v1` (`ml/shadow_service/contract.py`)

---

## 1. Strict Input & Output Schemas

- **`ShadowUrlRequest` (`extra="forbid"`):** `inspection_id` (1–64 chars), `url` (`http://`/`https://`, max 2048 chars), `model_version` (`Literal["url-model-v1.0.0"]`).
- **`ShadowWebsiteRequest` (`extra="forbid"`):** `inspection_id`, `url`, `title` (<=300), `body_text` (<=4000), `has_password_input`, `has_otp_input`, `has_card_input`, `external_form_action`, `external_link_ratio` (`0.0–1.0`), `redirect_count` (`0–20`), `has_suspicious_download`, `has_upi_id`, `has_phone_number`, `is_https`, `include_url_model`, `model_versions` (allowlisted `v1.1.0` & `v1.2.0`).
- **`ShadowModelPrediction`:** `model_version`, `model_name`, `artifact_sha256`, `feature_contract_version`, `status` (`executed`/`unavailable`/`error`), `production_active: false`, `predicted_label`, `raw_probability`, `calibrated_probability`, `confidence`, `candidate_risk_score`, `candidate_verdict`, `latency_ms`, `error`.

---

## 2. Preprocessing Parity Guarantees

- `url-model-v1.0.0` receives `[{"url": normalize_url(privacy_safe_url(url))}]`, matching `ml/url_model/predict.py`.
- `website-content-model-v1.1.0` and `v1.2.0` receive identical redacted dictionaries matching `ml/website_model/features_v5_1.py`.
- Verified in `test_schema_validation_and_size_limit` and `test_exact_model_parity_offline_vs_bridge`.
