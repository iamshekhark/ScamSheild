# ScamShield Phase 9.7 — Statistical Readiness

- **Target:** `FPR <= 0.10%` (`0.0010`) at domain-cluster level ($k = 0$ FPs).
- **Required Independent Legitimate Domains:** $n \ge 3,838$ (two-sided 95% Wilson CI, $z = 1.96$) or $n \ge 2,704$ (one-sided 95% Wilson UCB, $z = 1.645$).
- **Current Uncontaminated Real Legitimate Domains (`locked_final_test.csv`):** **`20`** (two-sided 95% Wilson UCB = **`16.11%`**).
- **Remaining Gap:** **`3,818`** independent legitimate domains (and **`100`** legitimate + **`100`** malicious real PaaS tenant URLs).
- **Readiness Verdict:** Not statistically ready for `FPR <= 0.10%` validation.
