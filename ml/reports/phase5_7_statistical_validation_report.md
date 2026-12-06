# ScamShield Phase 5.7 — Statistical Validation Report

**Date:** 2026-11-26  
**Method:** Independent binary evaluation (`legitimate` vs `malicious`) on untouched `splits_v5_1` test set (`n = 6,099`: `3,134` legitimate, `2,965` malicious) with two-sided 95% Wilson confidence intervals (`z = 1.96`).

---

## 1. Test-Set Metrics & Confidence Intervals (@ `0.50` / `@ 0.75`)

| Model | Accuracy (`0.50`) | Macro F1 (`0.50`) | FPR (`0.50`) + 95% Wilson CI | FPR (`0.75`) + 95% Wilson CI | FNR (`0.50`) + 95% Wilson CI | ROC-AUC | PR-AUC |
|---|---:|---:|---|---|---|---|---:|---:|
| `url-model-v1.0.0` | `0.9980` | `0.9980` | `0.383%` (`12/3134`, `[0.219%, 0.668%]`) | `0.255%` (`8/3134`, `[0.129%, 0.503%]`) | `0.000%` (`0/2965`, `[0.000%, 0.129%]`) | `0.9987` | `0.9973` |
| `website-content-model-v1.1.0` | `0.9972` | `0.9972` | `0.160%` (`5/3134`, `[0.068%, 0.373%]`) | `0.064%` (`2/3134`, `[0.018%, 0.232%]`) | `0.405%` (`12/2965`, `[0.232%, 0.706%]`) | `0.9983` | `0.9979` |
| `website-content-model-v1.2.0` | `0.9974` | `0.9974` | `0.191%` (`6/3134`, `[0.088%, 0.417%]`) | `0.160%` (`5/3134`, `[0.068%, 0.373%]`) | `0.337%` (`10/2965`, `[0.183%, 0.620%]`) | `0.9993` | `0.9979` |

- **Target FPR `<= 0.10%` Assessment:** **NOT MET.** Even `website-content-model-v1.1.0` at `0.75` (`0.064%`, `2/3,134`) has a 95% Wilson upper confidence bound of `0.232%` (`> 0.10%`), and `99.59%` of test samples lack HTML+DOM content.
