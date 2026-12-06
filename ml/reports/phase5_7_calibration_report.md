# ScamShield Phase 5.7 — Calibration & Threshold Validation Report

**Date:** 2026-11-26  
**Source:** `ml/reports/phase5_7_eval_metrics.json`

---

## 1. Calibration Metrics (`splits_v5_1` Test Set, `n = 6,099`)

| Model | Brier Score | ECE | NLL | Latency (`ms/sample`) |
|---|---:|---:|---:|---:|
| `url-model-v1.0.0` | `0.0032` | `0.0017` | `0.0219` | `0.0395` |
| `website-content-model-v1.1.0` | `0.0044` | `0.0018` | `0.0271` | `0.0214` |
| `website-content-model-v1.2.0` | `0.0046` | `0.0022` | `0.0194` | `0.0847` |

---

## 2. Operating-Point Trade-Offs (Validated on `val`, Applied to `test`)

- **Balanced (`0.50`):** Highest recall (`99.60–100%`), but FPR is `0.160–0.383%`.
- **Low-FPR (`0.75`):** Cuts `v1.1.0` FPR to `0.064%` (`2/3,134`) at `0.472%` FNR; `v1.2.0` FPR drops to `0.160%`.
- **High-Precision (`0.85`):** Cuts `v1.2.0` FPR to `0.096%` (`3/3,134`, 95% CI `[0.033%, 0.281%]`) with `0.438%` FNR.
- **Caveat:** Low ECE (`0.0017–0.0022`) on `splits_v5_1` reflects the `99.59%` URL-only test distribution, not real-world HTML calibration.
