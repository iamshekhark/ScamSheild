# ScamShield — Phase 1: Dataset Forensic Audit

**Date:** 2026-12-06  
**Final Status:** `DATASET_PARTIALLY_READY`  
*(Clean `evaluation_group_id` isolation in Phase 9.6 splits, but `locked_final_test.csv` has only 30 samples including 1 `synthetic_seed` row and 14 `tranco_top_1m` popularity-list proxies; `email_v2` has 1 train/val text overlap; `ocr_v4` has 17 test samples.)*

---

## 1. Dataset Inventory & Label Distributions

### 1.1 Phase 9.6 URL Intelligence Splits (`scamshield-intelligence/phase9_6/`)
| Split File | Records | Legit (`CONFIRMED` / `LIKELY`) | Malicious (`CONFIRMED`) | Missing URLs | Dup Norm URLs | Unique Domains |
|---|---:|---:|---:|---:|---:|---:|
| `train.csv` | 7,132 | 3,616 (`72` / `3,544`) | 3,516 | 0 | 0 | 4,936 |
| `dev_val.csv` | 1,605 | 782 (`19` / `763`) | 823 | 0 | 0 | 1,054 |
| `calibration.csv` | 1,395 | 766 (`22` / `744`) | 629 | 0 | 0 | 1,059 |
| `locked_final_test.csv` | 30 | 20 (`0` / `20`) | 10 | 0 | 0 | 30 |
| `provider_heldout_eval.csv` | 12 | 10 (`10` / `0`) | 2 | 0 | 0 | 7 |

- **Contamination Quarantine (`contamination_register.csv`)**: `1,960` historical records (`1,957` retired Phase 9 test URLs + `3` Phase 9.3 overlap entries including `tailwindcss.com`, `signincorrect.framer.website`, `caixa.seuapoioempresarial.com`, `slp.gdmaoka.com`, `wlu.gdmaoka.com`, `ra-krxu.vercel.app`) are excluded from `locked_final_test.csv`.
- **Provenance & Dates**: `retrieval_date` is populated on `100%` of Phase 9.6 rows (`7,132/7,132` train, `1,605/1,605` dev_val, `1,395/1,395` calibration, `30/30` locked_final_test, `12/12` provider_heldout_eval).

### 1.2 Other Task Datasets (`ml/datasets/`)
| Dataset | Train | Validation | Test | Labels Observed | Exact Overlap (`tr-te`, `tr-va`, `va-te`) |
|---|---:|---:|---:|---|---:|
| `splits_v2/url_*.json` | 2,399 | 514 | 517 | `legitimate`, `malicious` | `0`, `0`, `0` |
| `splits_v2/email_*.json` | 6,243 | 1,337 | 1,337 | `legitimate`, `phishing`, `spam` | `0`, **`1`**, `0` |
| `splits_v4/message_*.json` | 3,709 | 794 | 794 | `legitimate`, `spam`, `phishing` | `0`, `0`, `0` |
| `splits_v4/ocr_*.json` | 80 | 16 | 17 | `legitimate`, `scam` | `0`, `0`, `0` |
| `splits_v5_1/website_*.json` | 4,270 | 1,829 | 6,099 | `legitimate`, `phishing`, `scam` (2 tr / 4 te) | `0`, `0`, `0` |
| `processed/url_holdout_benchmark.json` | — | — | 28 | `legitimate`, `phishing` | Benchmark fixture |

---

## 2. Leakage Investigation (12-Point Check)
1. **Exact duplicate URLs across Phase 9.6 splits**: `0` across all 10 split pairs.
2. **Normalized URL duplicates across Phase 9.6 splits**: `0` within and across all splits.
3. **Same `evaluation_group_id` across Phase 9.6 splits**: `0` (`train` vs `dev_val`, `train` vs `calibration`, `train` vs `locked_final_test`, `dev_val` vs `locked_final_test`, `calibration` vs `locked_final_test` all `0`).
4. **Registrable domain / PaaS suffix overlap**: `3` shared PaaS suffixes (`framer.website`, `blogspot.com`, `000webhostapp.com`) between `train` and `dev_val`, and `2` between `train` and `calibration`, grouped by tenant (`evaluation_group_id`) rather than bare provider suffix; `0` domain overlap with `locked_final_test.csv` and `provider_heldout_eval.csv`.
5. **Provider-held-out isolation**: `firebaseapp.com`, `netlify.app`, `web.app` are isolated in `provider_heldout_eval.csv` (`12` rows, `0` overlap with `train`).
6. **Contamination & Indirect Test Feedback**: Quarantined in `contamination_register.csv` (`1,960` rows); `locked_final_test.csv` has `0` overlap.
7. **Post-outcome / label-derived features**: None detected in `features_v3_1.py` / `features_v3_2.py` (all features derived strictly from URL string).
8. **Source & Label Quality Caveats**:
   - `locked_final_test.csv` contains `14` `tranco_top_1m` rows (`LIKELY_LEGITIMATE` popularity proxy, not manually verified) and **`1` `synthetic_seed` row** (`http://track-click-campaign.buzz/redirect?target=unknown`, `CONFIRMED_MALICIOUS`), which must be separated from real-world metrics.
   - `email_v2` has `1` exact overlap between `email_train.json` and `email_validation.json`.
   - `ocr_v4` (`17` test rows) and `website_v5_1` (`scam` class with `2` train / `4` test rows) are too small for independent statistical claims on those sub-classes.

**Verdict:** `DATASET_PARTIALLY_READY` — Phase 9.6 URL splits (`train.csv`, `dev_val.csv`, `calibration.csv`, `locked_final_test.csv`, `provider_heldout_eval.csv`) are clean of cross-split leakage and safe for controlled candidate comparison, with explicit disclosure of the `N=30` locked test ceiling and the `1` synthetic row.
