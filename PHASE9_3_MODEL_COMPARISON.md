# ScamShield Phase 9.3 — Model Comparison (`v2.0.0` vs `v3.0.0` vs `v3.1.0` vs `v3.2.0-shadow`)

**Source:** `ml/reports/phase9_3_eval_metrics.json`

| Evaluation Suite | `v2.0.0` | `v3.0.0-shadow` | `v3.1.0-shadow` | `v3.2.0-shadow` |
|---|---|---|---|---|
| **Untouched Test (`n = 1,957`: 888 legit / 1,069 mal)** | `1 FP / 0 FN` (`FPR 0.11%`, `Brier 0.0005`) | `0 FP / 5 FN` (`FPR 0.00%`, `FNR 0.47%`, `Brier 0.0016`) | `0 FP / 4 FN` (`FPR 0.00%`, `FNR 0.37%`, `Brier 0.0014`) | **`0 FP / 5 FN` (`FPR 0.00%`, `FNR 0.47%`, `Brier 0.0018`, `ECE 0.0047`)** |
| **Phase 5 Hard-Negative Suite (`18` cases)** | `1 FP / 1 FN` | `0 FP / 0 FN` | `0 FP / 0 FN` | **`0 FP / 0 FN`** |
| **Shared Hosting 17 Fixtures (`8` legit / `9` mal)** | `7 FP / 0 FN` | `4 FP / 6 FN` | `5 FP / 5 FN` | **`1 FP / 6 FN`** (`7 -> 1` legit FP) |
| **New Independent PaaS 16 Eval (`10` legit / `6` mal)** | `10 FP / 0 FN` | `5 FP / 0 FN` | `6 FP / 1 FN` | **`2 FP / 1 FN`** (`10 -> 2` legit FP) |

## Per-Provider Performance (`v3.2.0-shadow` on New Independent PaaS 16)
- `vercel.app`: `0 / 2` legit FP, `0 / 1` mal FN
- `netlify.app`: `0 / 1` legit FP, `0 / 1` mal FN
- `pages.dev`: `0 / 1` legit FP, `1 / 1` mal FN
- `firebaseapp.com` / `web.app`: `0 / 2` legit FP, `0 / 1` mal FN
- `framer.website`: `1 / 2` legit FP, `0 / 1` mal FN
- `github.io`: `1 / 2` legit FP, `0 / 1` mal FN
