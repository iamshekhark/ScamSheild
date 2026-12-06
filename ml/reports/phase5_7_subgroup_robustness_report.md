# ScamShield Phase 5.7 — Subgroup & Robustness Evaluation

**Date:** 2026-11-26

---

## 1. `splits_v5_1` Subgroup Breakdown (@ `0.50`)

| Subgroup | `url-model-v1.0.0` | `website-content-model-v1.1.0` | `website-content-model-v1.2.0` |
|---|---|---|---|
| **Real External URL-Only (`n=6,074`)** | `FPR=0.032%` (`1/3117`), `FNR=0%` | `FPR=0.128%` (`4/3117`), `FNR=0.406%` | `FPR=0.160%` (`5/3117`), `FNR=0.338%` |
| **Curated HTML+DOM (`n=25`)** | **`FPR=64.7%` (`11/17`)**, `FNR=0%` | `FPR=5.88%` (`1/17`), `FNR=0%` | `FPR=5.88%` (`1/17`), `FNR=0%` |

- **Key Robustness Finding:** `url-model-v1.0.0` collapses on multi-path HTML+DOM test pages (`64.7%` FPR, `11/17`). International (`gob.es`), educational (`mit.edu`), delivery (`indiapost.gov.in`), and OAuth URLs also triggered FPs in `v1.1.0`/`v1.2.0` (`REGRESSION_32_CASES`). Country/language is never used as a threat signal.
