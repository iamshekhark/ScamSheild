# ScamShield Phase 9.2 — Model Comparison (`v2.0.0` vs `v3.0.0` vs `v3.1.0-shadow`)

**Source:** `ml/reports/phase9_2_eval_metrics.json`

## 1. Untouched Independent Test Split (`n = 1,957`: `888` legit / `1,069` mal, `0` domain overlap)

| Metric | `url-model-v2.0.0` | `url-model-v3.0.0-shadow` | `url-model-v3.1.0-shadow` |
|---|---:|---:|---:|
| **FP / TN** | `1 / 887` | **`0 / 888`** | **`0 / 888`** |
| **FPR (95% Wilson CI)** | `0.1126%` (`[0.02%, 0.64%]`) | **`0.00%` (`[0.00%, 0.4307%]`)** | **`0.00%` (`[0.00%, 0.4307%]`)** |
| **FN / TP** | `0 / 1,069` | `5 / 1,064` | **`4 / 1,065`** |
| **FNR (95% Wilson CI)** | `0.00%` | `0.4677%` (`[0.20%, 1.09%]`) | **`0.3742%` (`[0.1456%, 0.9582%]`)** |
| **Precision / Recall** | `0.9991` / `1.0000` | `1.0000` / `0.9953` | **`1.0000` / `0.9963`** |
| **Brier / ECE** | `0.000511` / `0.000511` | `0.001632` / `0.004907` | **`0.001404` / `0.004353`** |

## 2. Hard-Negative & Shared-Hosting Benchmarks

| Suite | `v2.0.0` | `v3.0.0-shadow` | `v3.1.0-shadow` |
|---|---|---|---|
| **Phase 5 Hard-Negative Suite (18 cases)** | `1 FP / 1 FN` | **`0 FP / 0 FN`** | **`0 FP / 0 FN`** |
| **Shared-Hosting 17 Fixtures (9 mal / 8 legit)** | `7 FP / 0 FN` | `4 FP / 6 FN` | `5 FP / 5 FN` |
| **Legitimate Shared Hosting (8 cases)** | `7 / 8` FP | `4 / 8` FP | `5 / 8` FP (`max_prob=0.9998`) |

**Key Honest Finding:** `v3.1.0-shadow` reduced untouched test FNs (`5 -> 4`, catching `ra-krxu.vercel.app/`) and improved Brier/ECE while keeping `0` FPs on `n = 888` and Phase 5 (`0/18`). However, **URL-only ML still false-positives `5/8` legitimate PaaS sites** because legitimate PaaS URLs were excluded from training while malicious PaaS URLs remained in `phishing_urls.csv`.
