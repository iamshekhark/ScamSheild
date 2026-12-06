# ScamShield Phase 9 — Independent Validation Report

**Model Evaluated:** `url-model-v3.0.0-shadow` (`sigmoid_platt` calibrated, `shadow_only: true`)  
**Untouched Independent Test Set:** `1,957` URLs (`888` legitimate, `1,069` malicious, `0` domain overlap with train/cal)

## 1. Threshold Sweep & Confidence Intervals

| Threshold | TP | FP | TN | FN | FPR (95% Wilson CI) | FNR (95% Wilson CI) | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---|---|---:|---:|---:|
| **0.50** | 1,064 | 0 | 888 | 5 | `0.00%` (`[0.00%, 0.4307%]`) | `0.4677%` (`[0.20%, 1.09%]`) | 1.0000 | 0.9953 | 0.9977 |
| **0.65** | 1,064 | 0 | 888 | 5 | `0.00%` (`[0.00%, 0.4307%]`) | `0.4677%` (`[0.20%, 1.09%]`) | 1.0000 | 0.9953 | 0.9977 |
| **0.75** | 1,064 | 0 | 888 | 5 | `0.00%` (`[0.00%, 0.4307%]`) | `0.4677%` (`[0.20%, 1.09%]`) | 1.0000 | 0.9953 | 0.9977 |
| **0.85** | 1,062 | 0 | 888 | 7 | `0.00%` (`[0.00%, 0.4307%]`) | `0.6548%` (`[0.32%, 1.35%]`) | 1.0000 | 0.9935 | 0.9967 |
| **0.90** | 1,061 | 0 | 888 | 8 | `0.00%` (`[0.00%, 0.4307%]`) | `0.7484%` (`[0.38%, 1.47%]`) | 1.0000 | 0.9925 | 0.9962 |

## 2. Per-Category Legitimate FPR (Test Set)
- `tranco_ranked_domain`: `0 / 878` (`0.00%`)
- `government_and_education_sites`: `0 / 4` (`0.00%`)
- `developer_and_documentation_sites`: `0 / 2` (`0.00%`)
- `ecommerce_and_marketplace_sites`: `0 / 2` (`0.00%`)
- `legitimate_support_sites`: `0 / 1` (`0.00%`)
- `official_login_and_oauth`: `0 / 1` (`0.00%`)

## 3. FPR Target (`<= 0.10%`) Assessment
- **Status:** **`NOT MET` (Statistically Underpowered at `n = 888` Legitimate Test Samples)**
- Although observed test FPR is **`0 / 888 = 0.00%`**, the 95% Wilson upper confidence bound is **`0.4307%` (`> 0.10%`)**. Statistically establishing `FPR <= 0.10%` at 95% confidence with `0` FPs requires **`>= 3,840`** independent legitimate test URLs.
