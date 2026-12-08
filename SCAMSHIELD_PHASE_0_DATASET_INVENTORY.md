# ScamShield — Phase 0: Dataset Inventory & Leakage Audit

**Date:** 2026-12-08  
**Mode:** Strictly Read-Only Audit (counts, distributions, duplicates, and overlaps computed directly from disk)

---

## 1. Friend's Project Datasets (`c:\vs code\Scam Sheild\backend\`)

| Dataset File | Records | Class Distribution | Exact / Near Dups | Malformed / Missing | Source & License | Leakage / Split Audit | Appropriate Task |
|---|---|---|---|---|---|---|---|
| `ml/datasets/prepared_samples.jsonl` | **5,272** | `ham`: 4,596 (87.2%)<br>`scam`: 676 (12.8%) | Exact: 0<br>Near: 22 | Malformed: 0<br>Missing: 0 | UCI SMS Spam Collection (CC BY 4.0) + ScamShield cyber-safety enrichment (`ml/datasets/README.md`) | Splits: `train=3690`, `dev=790`, `holdout=792`. **0 `clean_text` overlap** across splits. | **Message / SMS** only (not suitable for HTML forms or email headers). |
| `ml/datasets/prepared_urls.jsonl` | **1,934** | `target=1` (scam): 1,086 (56.2%)<br>`target=0` (legit): 848 (43.8%) | Exact: 0<br>Near: 40 | Malformed: 0<br>Missing: 0 (`label` key absent; uses `target`) | **100% synthetic** (`prepare_url_dataset.py` `_build_url_samples()`). License: repo MIT. | Splits: `train=1374`, `dev=296`, `holdout=264`. **0 domain overlap** across splits, but all splits share the same synthetic template generator. | **Synthetic / adversarial URL testing only** (do not use to claim real-world accuracy). |
| `evaluation/labeled_samples.jsonl` | **52** | `scam`: 28<br>`legit`: 24 | Exact: 0<br>Near: 0 | Malformed: 0<br>Missing: 0 | Curated local evaluation fixture | Small curated benchmark (`n=52`); not independent real-world validation. | Unit/smoke evaluation only. |
| `evaluation/labeled_samples_v3.jsonl` | **60** | `scam`: 32<br>`legit`: 28 | Exact: 0<br>Near: 0 | Malformed: 0<br>Missing: 0 | Synthetic (`synthetic-phishing-url`, `synthetic-benign-personal`, etc.) | Small synthetic benchmark (`n=60`). | Unit/smoke evaluation only. |

---

## 2. Existing Extension Datasets (`c:\vs code\scamshield-extension\`)

| Dataset Path | Records | Class Distribution | Source / Grouping | Appropriate Task |
|---|---|---|---|---|
| `ml/datasets/splits_v2/email_{train,validation,test}.json` | **8,917** (`6243 / 1337 / 1337`) | `legitimate`: 6,224 · `phishing`: 2,325 · `spam`: 368 | Template-hash grouped email splits | **Email** detection (`email_model`). |
| `ml/datasets/splits_v2/url_{train,validation,test}.json` | **3,430** (`2399 / 514 / 517`) | `malicious`: 1,849 · `legitimate`: 1,581 | PSL registrable-domain grouped | **URL** detection (`url_model`). |
| `ml/datasets/splits_v4/message_{train,validation,test}.json` | **5,297** (`3709 / 794 / 794`) | `legitimate`: 4,578 · `spam`: 643 · `phishing`: 76 | Message/SMS corpus | **Message / SMS** detection (`message_model`). |
| `ml/datasets/splits_v4/ocr_{train,validation,test}.json` | **113** (`80 / 16 / 17`) | `scam`: 77 · `legitimate`: 36 | Small OCR text corpus | **OCR** (`ocr_model`, small sample size). |
| `ml/datasets/splits_v5_1/website_{train,validation,test}.json` | **12,198** (`4270 / 1829 / 6099`) | `legitimate`: 6,028 · `phishing`: 6,164 · `scam`: 6 | Website URL+title+body+DOM splits | **Website content** (`website_model`, shadow-only). |
| `scamshield-intelligence/phase9_6/{train,dev_val,calibration,locked_final_test,provider_heldout_eval}.csv` | **10,174** (`7132 / 1605 / 1395 / 30 / 12`) + `1,960` in `contamination_register.csv` | `CONFIRMED_LEGITIMATE`, `LIKELY_LEGITIMATE`, `CONFIRMED_MALICIOUS` | Phase 9.6 deduplicated & contamination-audited URL/domain registry | **URL / domain** shadow evaluation & training. |

---

## 3. Task Segregation & Leakage Guardrails
- **Do not merge** `prepared_samples.jsonl` (SMS/messages) with `email_*` or `website_*` datasets.
- **Do not merge** `prepared_urls.jsonl` (synthetic templates) into `phase9_6` real-world URL training without flagging provenance as `synthetic`, as template patterns can cause shortcut learning.
- **PII / Secrets:** `prepared_samples.jsonl` normalizes phones/URLs/money to `<PHONE>`, `<URL>`, `<MONEY>`. Neither dataset contains `.env` secrets or live user credentials.
