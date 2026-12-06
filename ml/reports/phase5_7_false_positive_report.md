# ScamShield Phase 5.7 — False-Positive Validation Report

**Date:** 2026-11-26  
**Sources:** `ml/reports/phase5_7_eval_metrics.json` & `tests/phase5_7_regression.test.js`

---

## 1. `splits_v5_1` Legitimate FPR (`n = 3,134`)

| Model / Engine | FPR @ 0.50 | FPR @ 0.75 | FPR @ 0.85 |
|---|---:|---:|---:|
| `url-model-v1.0.0` | `0.383%` (`12/3,134`) | `0.255%` (`8/3,134`) | `0.255%` (`8/3,134`) |
| `website-content-model-v1.1.0` | `0.160%` (`5/3,134`) | `0.064%` (`2/3,134`) | `0.064%` (`2/3,134`) |
| `website-content-model-v1.2.0` | `0.191%` (`6/3,134`) | `0.160%` (`5/3,134`) | `0.096%` (`3/3,134`) |

---

## 2. 16-Case Legitimate Regression Suite (`REGRESSION_32_CASES` @ `0.50`)

- **Deterministic Engine (`tests/phase5_7_regression.test.js`):** **`0 / 9` FPs** (`Amazon bestseller`, `Spanish gov`, `Paytm same-origin OTP`, `IRCTC`, `HDFC`, `Microsoft login`, `F-Droid`, `Mozilla Support`, `Razorpay` all `< 20`).
- **`url-model-v1.0.0`:** **`10 / 16` FPs** (`LEG-02`, `LEG-03`, `LEG-04`, `LEG-05`, `LEG-06`, `LEG-07`, `LEG-08`, `LEG-12`, `LEG-14`, `LEG-16`) — URL-only model flags non-root legitimate paths/subdomains.
- **`website-content-model-v1.1.0`:** **`6 / 16` FPs** (`LEG-02` Spanish gov, `LEG-06` Microsoft OAuth, `LEG-07` F-Droid, `LEG-08` Mozilla Support, `LEG-09` MIT OCW, `LEG-12` India Post).
- **`website-content-model-v1.2.0`:** **`5 / 16` FPs** (`LEG-03` Paytm checkout, `LEG-06` Microsoft OAuth, `LEG-09` MIT OCW, `LEG-12` India Post, `LEG-14` Razorpay).

**Finding:** All three ML candidates exhibit unacceptably high false positives on unseen multi-path/international/checkout legitimate pages because `tranco_top_1m` training data is predominantly root `/` URLs.
