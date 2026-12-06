# Phase 7.6: Metrics Integrity & Expanded Evaluation

## Definitions
- `FPR = FRR = FP / (FP + TN)` (rejection threshold: `risk_score >= 40`).
- `FNR = FN / (FN + TP)`, `Precision = TP / (TP + FP)`, `Recall = TP / (TP + FN)`, `Specificity = TN / (TN + FP)`.
- Confidence intervals computed with Wilson 95% score interval (`z = 1.96`).

## Independent Hard-Negative Evaluation (`7.6-5`, Zero Overlap with Phase 7.5 Dataset)
| Modality | Samples (`TN + FP`) | False Positives | FPR / FRR | 95% Wilson CI |
| :--- | ---: | ---: | ---: | :--- |
| **Website / URL** | 300 | 0 | 0.00% | `[0.00%, 1.26%]` |
| **Email** | 300 | 0 | 0.00% | `[0.00%, 1.26%]` |
| **Message / SMS** | 300 | 0 | 0.00% | `[0.00%, 1.26%]` |
| **Payment / UPI** | 300 | 0 | 0.00% | `[0.00%, 1.26%]` |

*(Note: These 1,200 independent samples are synthetic controlled hard-negatives; real-world FRR must be confirmed separately with human-reviewed production/staging observations.)*
