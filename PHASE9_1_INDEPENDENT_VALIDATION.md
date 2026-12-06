# ScamShield Phase 9.1 — Independent Model Comparison (`n = 1,957`)

Evaluated on the **exact same untouched test split** (`888` legitimate URLs / `875` domains; `1,069` malicious URLs) at threshold `0.50`:

| Metric | `url-model-v1.0.0` | `url-model-v2.0.0` | `url-model-v3.0.0-shadow` |
|---|---|---|---|
| **FP / Legit (`888`)** | `3` | `1` | **`0`** |
| **FPR (95% Wilson CI)** | `0.3378%` (`[0.115%, 0.9886%]`) | `0.1126%` (`[0.0199%, 0.6351%]`) | **`0.00%` (`[0.00%, 0.4307%]`)** |
| **FN / Mal (`1,069`)** | `0` | `0` | `5` |
| **FNR (95% Wilson CI)** | `0.00%` (`[0.00%, 0.3581%]`) | `0.00%` (`[0.00%, 0.3581%]`) | `0.4677%` (`[0.20%, 1.09%]`) |
| **Precision / Recall** | `0.9972` / `1.0000` | `0.9991` / `1.0000` | `1.0000` / `0.9953` |
| **PR-AUC** | `0.998131` | `0.999065` | **`0.999998`** |
| **Brier / ECE** | `0.001551` / `0.001797` | `0.000511` / `0.000511` | `0.001632` / `0.004907` |
| **Phase 5 Hard-Negative Suite (18 cases)** | `8 FP / 0 FN` | `1 FP / 1 FN` | **`0 FP / 0 FN`** |

*Note:* `v1.0.0` and `v2.0.0` were trained on earlier splits (`splits_v2` / `splits_v5_1`) that overlap with `test_idx` domains, whereas `v3.0.0-shadow` had **0** domain overlap with `test_idx`.
