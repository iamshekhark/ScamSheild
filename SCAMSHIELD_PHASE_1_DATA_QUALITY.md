# ScamShield — Phase 1: Dataset Quality & Contamination Analysis

**Date:** 2026-12-08  
**Mode:** Strictly Read-Only Audit

## 1. Quality, Duplicate & Leakage Measurements

| Dataset | Records | Class Distribution | Exact Dups | Near Dups | Missing / Malformed | Split Leakage | Key Findings |
|---|---|---|---|---|---|---|---|
| `Scam Sheild/.../prepared_samples.jsonl` | **5,272** | `ham`: 4,596 (87.2%)<br>`scam`: 676 (12.8%) | 0 | 22 | 0 | `clean_text` overlap: **0** across `train (3690) / dev (790) / holdout (792)` | **90.8% overlap (`4,767` / `5,250` unique normalized texts) with `splits_v4/message_*`**. Remaining ~483 records are friend's enrichment (transactional ham + cyber lures). Strong class imbalance (6.8:1 ham:scam). |
| `Scam Sheild/.../prepared_urls.jsonl` | **1,934** | `target=1`: 1,086 (56.2%)<br>`target=0`: 848 (43.8%) | 0 | 40 | 0 (`target` key used instead of `label`) | Domain overlap: **0** across `train (1374) / dev (296) / holdout (264)` | **100% template-generated (`_build_url_samples()`)**. 26 legitimate domains overlap with `phase9_6`. Cannot be used for real-world generalization claims. |
| `Scam Sheild/.../labeled_samples.jsonl` | **52** | `scam`: 28 · `legit`: 24 | 0 | 0 | 0 | N/A (eval only) | Too small for statistical generalization; mixes URL and text `input_type`. |
| `Scam Sheild/.../labeled_samples_v3.jsonl` | **60** | `scam`: 32 · `legit`: 28 | 0 | 0 | 0 | N/A (eval only) | Synthetic (`synthetic-phishing-url`, etc.). |
| `scamshield-extension/.../splits_v2/email_*` | **8,917** | `legitimate`: 6,224 · `phishing`: 2,325 · `spam`: 368 | 0 | — | 0 | Template-hash grouped (`6243 / 1337 / 1337`) | Clean schema; `spam` minority class (4.1%). |
| `scamshield-extension/.../splits_v2/url_*` | **3,430** | `malicious`: 1,849 · `legitimate`: 1,581 | 0 | — | 0 | PSL registrable-domain grouped (`2399 / 514 / 517`) | Balanced; note Tranco popularity != verified safety (`LIKELY_LEGITIMATE` caveat in `phase9_6`). |
| `scamshield-extension/.../splits_v4/message_*` | **5,297** | `legitimate`: 4,578 · `spam`: 643 · `phishing`: 76 | 0 | 34 | 0 | `3709 / 794 / 794` | `phishing` class is severely underrepresented (`76` total: 55 train, 11 val, 10 test). |
| `scamshield-extension/.../splits_v4/ocr_*` | **113** | `scam`: 77 · `legitimate`: 36 | 0 | — | 0 | `80 / 16 / 17` | Very small sample size (`n=113`); insufficient for standalone production activation. |
| `scamshield-extension/.../splits_v5_1/website_*` | **12,198** | `legitimate`: 6,028 · `phishing`: 6,164 · `scam`: 6 | 0 | — | 0 | `4270 / 1829 / 6099` | `scam` class has only 6 samples; `website_model` remains shadow-only (`production_active: false`). |
| `scamshield-extension/.../phase9_6/*.csv` | **10,174** (+1,960 contam.) | `CONFIRMED_LEGITIMATE`, `LIKELY_LEGITIMATE`, `CONFIRMED_MALICIOUS` | 0 | — | 0 | Contamination register (`1,960` rows) + `locked_final_test.csv` (`30`) + `provider_heldout_eval.csv` (`12`) | `CONFIRMED_LEGITIMATE` count is small (`72` train, `19` dev_val, `22` calibration) vs `LIKELY_LEGITIMATE` (`3,544` train); `locked_final_test.csv` must remain untouched. |

## 2. Specific Contamination & Shortcut Risks
1. **Cross-Project Message Overlap:** Merging `prepared_samples.jsonl` into `splits_v4/message_*` without deduplication would leak **4,767 UCI SMS samples** across train/test boundaries.
2. **Token Shortcut Bias (`<MONEY>`, `<URL>`, `<CODE>`):** Documented in `Scam Sheild/backend/ml/reports/baseline_audit.md` — transactional alerts containing bank/OTP/currency tokens triggered 43.5% FPR on OOD benign SMS before transactional enrichment.
3. **Synthetic URL Shortcut Bias:** `prepared_urls.jsonl` uses fixed lists of 26 brands, 18 lures, and 14 TLDs; models trained on it memorize template combinations rather than real-world URL distributions.
