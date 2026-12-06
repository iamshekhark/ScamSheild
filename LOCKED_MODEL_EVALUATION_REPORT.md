# ScamShield — Phase 7: Locked Final Model Evaluation Report

**Date:** 2026-12-06  
**Evaluated Candidate:** `url_model_v3_2_1_repro_candidate.joblib` (`Phase9_3UrlFeaturizer` + `LogisticRegression(C=1.5)` + Platt Sigmoid)  
**Note:** Evaluated **once** after training and calibration were frozen.

---

## 1. Locked Final Test & Provider-Held-Out Results

| Evaluation Set | N | Legit | Mal | TP | FP | TN | FN | Precision | Recall | Spec | F1 | FPR (`95% Wilson CI`) | FNR (`95% Wilson CI`) | ROC-AUC | PR-AUC | Brier | ECE |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---:|---:|---:|---:|
| `locked_final_test.csv` (All) | 30 | 20 | 10 | 8 | 3 | 17 | 2 | 0.7273 | 0.8000 | 0.8500 | 0.7619 | `15.00%` `[5.24%, 36.04%]` | `20.00%` `[5.67%, 50.98%]` | 0.9150 | 0.8225 | 0.1301 | 0.1239 |
| `locked_final_test.csv` (Real-Only, excl. `synthetic_seed`) | 29 | 20 | 9 | 7 | 3 | 17 | 2 | 0.7000 | 0.7778 | 0.8500 | 0.7368 | `15.00%` `[5.24%, 36.04%]` | `22.22%` `[6.32%, 54.74%]` | 0.9111 | 0.8085 | 0.1346 | 0.1287 |
| `provider_heldout_eval.csv` (`firebaseapp`, `netlify`, `web.app`) | 12 | 10 | 2 | 2 | 3 | 7 | 0 | 0.4000 | 1.0000 | 0.7000 | 0.5714 | `30.00%` `[10.78%, 60.32%]` | `0.00%` `[0.00%, 65.76%]` | 1.0000 | 1.0000 | 0.1110 | 0.2198 |
| `url_holdout_benchmark.json` (Adversarial/Synthetic Stress) | 28 | 12 | 16 | 7 | 1 | 11 | 9 | 0.8750 | 0.4375 | 0.9167 | 0.5833 | `8.33%` `[1.49%, 35.39%]` | `56.25%` `[33.18%, 76.90%]` | 0.7500 | 0.8393 | 0.3056 | 0.3305 |
| `tests/phase7_5_frr_dataset.json` (15 Legit Hard-Negatives) | 15 | 15 | 0 | 0 | 0 | 15 | 0 | — | — | 1.0000 | — | `0.00%` `[0.00%, 20.39%]` | — | — | — | — | — |

> **Critical Statistical Honesty Note:** Zero observed false positives on `N=15` (`phase7_5_frr_dataset`) gives a 95% Wilson upper bound of **`20.39%`** — never `0%` true population FPR. On `locked_final_test.csv` (`N=30`), FPR is **`15.00%`** (`3/20`) and FNR is **`20.00%`** (`2/10`), demonstrating significant domain-shift degradation compared to `dev_val.csv` (`0.13%` FPR).

---

## 2. Required Stress Test Breakdown (Pure ML Candidate Alone)

| Stress Case | URL | Expected | Calibrated Prob | Pure ML Pred | Status |
|---|---|---|---:|---:|---|
| Benign baseline | `https://example.com/` | Legit | 0.0109 | Legit | PASS |
| JioMart regression | `https://www.jiomart.com/` | Legit | 0.0125 | Legit | PASS |
| UiPath OAuth regression | `https://account.uipath.com/oauth/authorize?...` | Legit | 0.0109 | Legit | PASS |
| Less-popular gov domain | `https://www.incometax.gov.in/iec/foportal/` | Legit | 0.0116 | Legit | PASS |
| Long query search URL | `https://www.amazon.in/s?k=mechanical+keyboard&...` | Legit | 0.7567 | Malicious | **FAIL (FP)** |
| Lookalike brand | `https://paypa1.com/login-verify` | Malicious | 0.0165 | Legit | **FAIL (FN)** |
| Punycode homograph | `https://xn--pple-43d.com/` | Malicious | 0.0158 | Legit | **FAIL (FN)** |
| URL shortener | `https://bit.ly/3xTest` | Malicious | 0.0111 | Legit | **FAIL (FN)** |
| IP-based URL | `http://192.168.1.50/verify` | Malicious | 0.9850 | Malicious | PASS |
| Subdomain impersonation | `https://sbi-kyc-update.com/login` | Malicious | 0.4427 | Legit | **FAIL (FN)** |
| Unseen PaaS phish | `https://ra-krxu.vercel.app/` | Malicious | 0.0673 | Legit | **FAIL (FN)** |

### Key Takeaway
Pure statistical URL ML alone misses homoglyph typosquats (`paypa1.com`), punycode (`xn--pple-43d.com`), and URL shorteners (`bit.ly`), and over-triggers on long benign query strings (`amazon.in/s?k=...`). In ScamShield's **Hybrid Architecture**, deterministic security rules (`detectionEngine.ts`) catch `paypa1.com`, `xn--`, `192.168.1.50`, and `sbi-kyc-update.com` while the Severity Floor Guarantee prevents ML from downgrading them.
