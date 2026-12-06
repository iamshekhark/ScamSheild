# ScamShield Phase 5 — Website Content Model Training Report

**Date:** 2026-11-26  
**Model Version:** `website-content-model-v1.0.0`  
**Status:** `NEEDS MORE DATA` (`production_active: false`)

---

## 1. Task Separation & Feature Design

To prevent email/SMS assumptions (`From:`, `Subject:`, `SPF/DKIM`) from leaking into website classification, a dedicated website module was built:

- `ml/website_model/features.py`:
  - `WebsiteHybridFeaturizer`: Word TF-IDF (`ngram_range=(1, 2)`, `max_features=3000`, `sublinear_tf=True`) over scrubbed, normalized `title + body_text`, concatenated with `StandardScaler(with_mean=False)` over **14 website-specific structured features** (`WEBSITE_STRUCTURED_FEATURE_NAMES`):
    1. `text_length`
    2. `has_password_input`
    3. `has_otp_input`
    4. `has_card_input`
    5. `external_form_action`
    6. `external_link_ratio`
    7. `redirect_count`
    8. `has_suspicious_download`
    9. `has_upi_id`
    10. `has_phone_number`
    11. `is_https`
    12. `coercion_hits`
    13. `contextual_prize_fee`
    14. `negation_guard`

---

## 2. Dataset Splits & Leakage Prevention

- **Dataset Version:** `5.0.0-alpha` (`ml/datasets/manifests/website_v5_manifest.json`)
- **Grouping Strategy:** `public_suffix_list_registrable_domain` (`ml/datasets/splits_v5/website_{train,validation,test}.json`)
- **Zero Domain Leakage:** `true` (verified by `test_website_splits_zero_domain_leakage`)
- **Split Counts:**
  - Train: `20` (`legitimate`: 13, `phishing`: 6, `scam`: 1)
  - Validation: `6` (`legitimate`: 2, `phishing`: 2, `scam`: 2)
  - Test: `6` (`legitimate`: 3, `phishing`: 1, `scam`: 2)

---

## 3. Candidate Comparison & Held-Out Test Metrics

| Candidate | Val Accuracy | Val Macro F1 | Val FPR |
|---|---:|---:|---:|
| `Hybrid_TFIDF_Structured_LR` (Selected) | 0.8333 | 0.8222 | 0.0000 |
| `Hybrid_TFIDF_Structured_LinearSVM` | 0.6667 | 0.5556 | 0.0000 |
| `Structured_RandomForest` | 0.6667 | 0.5556 | 0.0000 |
| `Structured_HistGradientBoosting` | 0.3333 | 0.1667 | 0.0000 |

- **Selected Model:** `Hybrid_TFIDF_Structured_LR`
- **Calibration Method:** `none` (`calibrated: false`)
- **Held-Out Test Metrics (`n=6`, from `ml/reports/phase5_website_eval.json`):**
  - Accuracy: `0.6667`
  - Macro Precision: `0.4167`
  - Macro Recall: `0.6667`
  - Macro F1: `0.5079`
  - ROC AUC: `1.0`
  - PR AUC: `1.0`
  - False Positive Rate (FPR): `0.0000` (`0/3` legitimate test pages)
  - 95% Wilson Upper Confidence Bound on FPR: `0.5615`
  - False Negative Rate (FNR): `0.3333`
  - Inference Latency: `0.3752 ms/sample`
  - Artifact Size: `10,742 bytes` (`0.0102 MB`)
  - SHA-256: `faa3a6579059ed6d89307508663fc296ba18068689ff66b13945d02443fec5f7`

---

## 4. Honest Readiness Assessment

- **Target Gate:** `FPR <= 0.10%` with sufficient statistical power requires `n >= 3,000` legitimate held-out pages.
- **Current Sample Size:** `0/3` legitimate test pages (`95% Wilson UCB = 56.15%`).
- **Conclusion:** **`NEEDS MORE DATA`**. The artifact remains in shadow mode (`production_active: false`) in `ml/artifacts/registry.json`.
