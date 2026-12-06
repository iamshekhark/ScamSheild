# ScamShield Phase 5.7 — False-Negative Validation Report

**Date:** 2026-11-26  
**Sources:** `ml/reports/phase5_7_eval_metrics.json` & `tests/phase5_7_regression.test.js`

---

## 1. `splits_v5_1` Malicious FNR (`n = 2,965`)

| Model | FNR @ 0.50 | FNR @ 0.75 | FNR @ 0.85 |
|---|---:|---:|---:|
| `url-model-v1.0.0` | `0.000%` (`0/2,965`) | `0.068%` (`2/2,965`) | `0.068%` (`2/2,965`) |
| `website-content-model-v1.1.0` | `0.405%` (`12/2,965`) | `0.472%` (`14/2,965`) | `0.472%` (`14/2,965`) |
| `website-content-model-v1.2.0` | `0.337%` (`10/2,965`) | `0.337%` (`10/2,965`) | `0.438%` (`13/2,965`) |

---

## 2. 16-Case Malicious Regression Suite (`REGRESSION_32_CASES` @ `0.50`)

- **Deterministic Engine (`tests/phase5_7_regression.test.js`):** **`0 / 4` FNs** (`Fake Microsoft support`, `Malicious APK download`, `External credential collection`, `Remote-access support scam` all `>= 70`).
- **`url-model-v1.0.0`:** **`1 / 16` FN** (`MAL-10` fake delivery `indiapost-package-fee.top/pay`).
- **`website-content-model-v1.1.0`:** **`3 / 16` FNs** (`MAL-01` stealth credential harvesting on clean domain `cdn-portal-assets.com`, `MAL-10` fake delivery, `MAL-11` investment scam).
- **`website-content-model-v1.2.0`:** **`1 / 16` FN** (`MAL-01` stealth credential harvesting on `cdn-portal-assets.com`).
