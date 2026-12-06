# ScamShield Phase 5.1 — Dataset Expansion Report

**Date:** 2026-11-26  
**Dataset Version:** `5.1.0` (`ml/datasets/manifests/website_v5_1_manifest.json`)  
**Splits Directory:** `ml/datasets/splits_v5_1/` (Phase 5 `splits_v5/` and `website-content-model-v1.0.0` preserved intact)

---

## 1. Sources, Provenance & Licensing

To avoid misrepresenting synthetic examples as crawled live websites, every record in `splits_v5_1` is tagged with `source`, `license`, `collection_date`, and `is_synthetic_html`:

| Source | Type | License / Provenance |
|---|---|---|
| `tranco_top_1m` (`legitimate_urls.json`) | Real external legitimate URLs (`is_synthetic_html: false`) | Tranco Public Research List (`2026-04-01`) |
| `mitchellkrogza_phishing` & `openphish_feed` (`phishing_urls.json`) | Real external phishing URLs (`is_synthetic_html: false`) | Open Source Threat Feed (`2026-04-01`) |
| `verified_review` & `human_review_queue` (`verified_samples.json`, `task="url"`) | Human-reviewed URLs with `reviewed_at` timestamps (`is_synthetic_html: false`) | ScamShield Verified Review |
| `scamshield_website_curated_v5_1` | Curated/synthetic HTML+DOM website content examples (`is_synthetic_html: true`) | ScamShield Project Open Source (`2026-11-26`) |

---

## 2. Deduplication & Leakage Prevention

- **Input Total:** `12,368` records
- **Exact Duplicates Removed:** `22`
- **Near-Duplicates Removed:** `148` (normalized URL host/path + title/body shingle key)
- **Deduplicated Total:** `12,198` records
- **Grouping Strategy:** `public_suffix_list_registrable_domain`
- **Cross-Split Registrable Domain Overlap:**
  - Train ∩ Validation: `0`
  - Train ∩ Test: `0`
  - Validation ∩ Test: `0`

---

## 3. Split Distribution

| Split | Total | Legitimate | Phishing | Scam | Real External URLs | Curated/Synthetic HTML |
|---|---:|---:|---:|---:|---:|---:|
| **Train** | 4,270 | 1,919 | 2,349 | 2 | 4,262 | 8 |
| **Validation** | 1,829 | 975 | 854 | 0 | 1,822 | 7 |
| **Test (Untouched)** | 6,099 | 3,134 | 2,961 | 4 | 6,074 | 25 |

> [!NOTE]
> The 6,074 real external URL records in the test set contain URL/domain/scheme signals without fetched HTML bodies (`is_synthetic_html: false`), whereas HTML+DOM content features are exercised on the 40 curated/synthetic HTML records across splits (25 in test).
