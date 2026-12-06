# ScamShield — Phase 11: Final Model Release Decision

**Date:** 2026-12-06  
**Final Status:** `DEMO_READY_WITH_LIMITATIONS`

---

## 1. Decision Summary
- **Production Activation:** **PROHIBITED** (`active_version: null`, `production_active: false`). No Edge Function, Supabase schema, production threshold, or model registry promotion was performed.
- **Best-Supported Architecture:** **Deterministic Security Rules (`supabase/functions/_shared/detectionEngine.ts`)** as the active defense layer, paired with **`url-model-v3.2.0-shadow`** (reproducibly verified as `url_model_v3_2_1_repro_candidate.joblib`: `Phase9_3UrlFeaturizer` + `LogisticRegression(C=1.5)` + Platt Sigmoid) strictly in **Shadow Mode**.
- **College Demonstration Readiness:** **Ready with documented limitations** (`DEMO_READY_WITH_LIMITATIONS`).

---

## 2. Evidence Summary
- **Dataset Used:** `scamshield-intelligence/phase9_6/` (`train=7,132`, `dev_val=1,605`, `calibration=1,395`, `locked_final_test=30`, `provider_heldout_eval=12`).
- **Leakage Audit:** `0` `evaluation_group_id` overlap across Phase 9.6 splits; `1,960` historical records quarantined. Disclosed caveats: `locked_final_test.csv` contains `1` `synthetic_seed` row and `14` `tranco_top_1m` popularity-list proxies; `email_v2` contains `1` train/val exact text overlap.
- **Training Performed:** Reproducible training run (`seed=42`) on `train.csv` + Platt calibration on `calibration.csv` in `scratch/` without overwriting `ml/artifacts/`.
- **Locked Evaluation Result (`locked_final_test.csv`):**
  - **All 30 (`N=30`):** FPR `15.00%` (`3/20`, 95% Wilson CI `[5.24%, 36.04%]`), FNR `20.00%` (`2/10`, 95% Wilson CI `[5.67%, 50.98%]`), Precision `72.73%`, Recall `80.00%`, F1 `0.7619`.
  - **Real-Only 29 (`N=29`, excl. `synthetic_seed`):** FPR `15.00%` (`3/20`), FNR `22.22%` (`2/9`).
  - **Provider-Held-Out (`N=12`):** FPR `30.00%` (`3/10`, 95% CI `[10.78%, 60.32%]`), FNR `0.00%` (`0/2`, 95% CI `[0.00%, 65.76%]`).
  - **Calibration:** `dev_val` Platt Brier `0.003344`, ECE `0.012161`; `locked_final_test` Brier `0.130074`, ECE `0.123901`.
- **Integration & Regression:** `47/47` Python ML tests (`pytest ml/tests`), `58/58` Node.js security/UI regression tests, and clean `tsc && vite build` (`144` modules).

---

## 3. Known Limitations & Why Production Activation Remains Blocked
1. **Insufficient Independent Test Volume:** `20` legitimate locked test samples cannot statistically validate a `<= 0.10%` FPR target (requires `>= 3,840` independently verified legitimate URLs).
2. **Out-of-Distribution Shift:** FPR jumped from `0.13%` (`dev_val`) to `15.00%` (`locked_final_test`) and `30.00%` (`provider_heldout_eval`), and ECE degraded from `0.0122` to `0.1239`.
3. **Pure Lexical Blind Spots:** Pure URL ML misses unseen homoglyph typosquats (`paypa1.com`), punycode (`xn--pple-43d.com`), and shorteners (`bit.ly`) without deterministic rule coverage.
