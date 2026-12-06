# Phase 7.5: ML Model & Threshold Analysis (Validation Split Only)

Evaluated existing shadow candidates on `ml/datasets/splits_v5_1/website_validation.json` (`n = 1,829`, domain-grouped split, no retraining performed):

## `website-content-model-v1.1.0` (Default Threshold: `0.65`)
| Threshold | TP | FP | TN | FN | FPR (95% CI) | FNR (95% CI) | Precision | Recall | Specificity |
| ---: | ---: | ---: | ---: | ---: | :--- | :--- | ---: | ---: | ---: |
| `0.40` | 854 | 1 | 974 | 0 | 0.10% [0.02%, 0.58%] | 0.00% [0.00%, 0.45%] | 99.88% | 100.00% | 99.90% |
| `0.50` | 854 | 1 | 974 | 0 | 0.10% [0.02%, 0.58%] | 0.00% [0.00%, 0.45%] | 99.88% | 100.00% | 99.90% |
| `0.60` | 854 | 1 | 974 | 0 | 0.10% [0.02%, 0.58%] | 0.00% [0.00%, 0.45%] | 99.88% | 100.00% | 99.90% |
| `0.70` | 853 | 0 | 975 | 1 | 0.00% [0.00%, 0.39%] | 0.12% [0.02%, 0.66%] | 100.00% | 99.88% | 100.00% |
| `0.80` | 853 | 0 | 975 | 1 | 0.00% [0.00%, 0.39%] | 0.12% [0.02%, 0.66%] | 100.00% | 99.88% | 100.00% |

## `website-content-model-v1.2.0` (Default Threshold: `0.50`)
| Threshold | TP | FP | TN | FN | FPR (95% CI) | FNR (95% CI) | Precision | Recall | Specificity |
| ---: | ---: | ---: | ---: | ---: | :--- | :--- | ---: | ---: | ---: |
| `0.40–0.70` | 854 | 1 | 974 | 0 | 0.10% [0.02%, 0.58%] | 0.00% [0.00%, 0.45%] | 99.88% | 100.00% | 99.90% |
| `0.80` | 851 | 0 | 975 | 3 | 0.00% [0.00%, 0.39%] | 0.35% [0.12%, 1.03%] | 100.00% | 99.65% | 100.00% |

**Decision:** Both shadow candidates already achieve `<= 0.10%` FPR on validation; no retraining or production threshold change is warranted.
