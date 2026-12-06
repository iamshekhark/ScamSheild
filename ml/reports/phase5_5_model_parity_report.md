# ScamShield Phase 5.5 — Model Parity Report

**Date:** 2026-11-26  
**Test:** `test_exact_model_parity_offline_vs_bridge` (`ml/tests/test_phase5_5_shadow_bridge.py`)

---

## 1. Parity Measurements (Offline Python Pipeline vs FastAPI Bridge)

Evaluated `10` controlled website fixtures across all `3` candidate models (`30` total model evaluations):

| Model Version | Test Samples | Matching Predictions | Mismatched Predictions | Max Abs Probability Diff |
|---|---:|---:|---:|---:|
| `url-model-v1.0.0` | 10 | **10** | 0 | `<= 0.0001` |
| `website-content-model-v1.1.0` | 10 | **10** | 0 | `<= 0.0001` |
| `website-content-model-v1.2.0` | 10 | **10** | 0 | `<= 0.0001` |
| **Total** | **30** | **30** | **0** | **`<= 0.0001`** |

- During initial parity testing, a real bug was caught and fixed: `shadow_pipeline.py` previously selected `url-model-v2.0.0` (`sorted(...)`) while the bridge selected `url-model-v1.0.0`. Pinning `url-model-v1.0.0` in `shadow_pipeline.py` achieved `30/30` exact parity.
