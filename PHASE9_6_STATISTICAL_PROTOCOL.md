# ScamShield Phase 9.6 — Statistical Protocol

1. **Target:** `FPR <= 0.10%` (`0.0010`) on an independent legitimate domain test set.
2. **Independent Statistical Unit:** One `evaluation_group_id` (unique `registrable_domain` for independent sites, or unique `tenant_identifier` for PaaS). Correlated URLs sharing a group are aggregated (`max(prob)`) so they count as **1** domain observation, never multiple independent observations.
3. **Sample-Size Calculation ($k = 0$ observed FPs):**
   - **Two-sided 95% Wilson CI ($z = 1.96$):** $\frac{z^2}{n + z^2} \le 0.0010 \implies n \ge \frac{1.96^2 \times 0.999}{0.001} = 3,837.76 \implies \mathbf{n \ge 3,838}$ independent legitimate domains.
   - **One-sided 95% Wilson UCB ($z = 1.645$):** $\frac{1.645^2}{n + 1.645^2} \le 0.0010 \implies \mathbf{n \ge 2,704}$ independent legitimate domains.
4. **Current `locked_final_test.csv` Status:** Contains `20` legitimate domains ($\text{UCB}_{95\%,\text{two-sided}} = \frac{1.96^2}{20 + 1.96^2} = 16.11\%$), so the `0.10%` target cannot be evaluated until `>= 3,838` fresh independent legitimate domains are collected.
