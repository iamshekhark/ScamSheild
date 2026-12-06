# ScamShield Phase 5.3 — Website Model False Positive Report

**Date:** 2026-11-26  
**Models Compared (Exact `splits_v5_1` Test Set, `n = 6,099`):** `website-content-model-v1.1.0` (`Structured_RandomForest`) vs `website-content-model-v1.2.0` (`Hybrid_URL_Content_Structured_LR`), both `production_active: false`.

---

## 1. Exact Feature Trace for `v1.1.0` False Positives

Top feature importances in `website-content-model-v1.1.0` (`Structured_RandomForest`):
`is_https (0.1500)`, `url_length (0.1409)`, `path_length (0.1131)`, `external_form_action (0.1121)`, `external_link_ratio (0.1116)`.

| URL | Exact Feature Values | `v1.1.0` Output | Root Cause |
|---|---|---|---|
| `https://www.amazon.in/gp/bestsellers` (`human_review_queue`) | `url_length=36.0`, `path_length=15.0`, `subdomain_count=1.0`, `is_https=1.0`, `text_length=0.0` | `prob = 1.0` (FP) | `tranco_top_1m` consists mostly of root URLs (`path_length=1.0`), whereas `phishing_urls.json` has `path_length > 1`; `Structured_RandomForest` learned `path_length > 1 && text_length == 0 => phishing`. |
| `https://administracionelectronica.gob.es/` (`tranco_top_1m`) | `url_length=41.0`, `path_length=1.0`, `subdomain_count=1.0`, `is_https=1.0`, `text_length=0.0` | `prob = 1.0` (FP) | Long international government domain (`url_length=41.0`) + naive `gob.es` label count (`subdomain_count=1.0`) triggered `Structured_RandomForest`'s length split without TF-IDF context. |

---

## 2. `v1.1.0` vs `v1.2.0` Comparison on `splits_v5_1` (`n = 6,099`)

| Metric | `v1.1.0` (`Structured_RandomForest`) | `v1.2.0` (`Hybrid_URL_Content_Structured_LR`) |
|---|---:|---:|
| **Accuracy** | `0.9966` | `0.9966` |
| **Macro F1** | `0.8128` | `0.6646` |
| **FPR (Legit `n=3,134`)** | `0.064%` (`2/3,134`) | `0.191%` (`6/3,134`) |
| **FNR (Threat `n=2,965`)** | `0.472%` (`14/2,965`) | `0.337%` (`10/2,965`) |
| **`administracionelectronica.gob.es/`** | **FP** | **Pass (Fixed)** |
| **`amazon.in/gp/bestsellers`** | **FP** | **FP** |

`v1.2.0` eliminated the Spanish government portal FP and reduced FNR (`14 -> 10`), but URL char n-gram weights introduced 4 additional FPs (`paytmpayments.com`, `ssl-images-amazon.com`, `eu-1-id5-sync.com`, `app-analytics-services-att.com`, `xn--18-3qi3cza3b2a2dxc4b9a.com`). Both models remain in shadow mode (`production_active: false`).
