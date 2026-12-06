# ScamShield Phase 9.5 — Statistical Recalculation (`v3.2.0-shadow` @ `0.50`)

## 1. Per-Class & Overall Metrics (`test_idx`, `n = 1,957` URLs)
- **Legitimate (`n = 888` URLs / `875` domains):** Precision `0.9944`, Recall (Specificity) `1.0000`, F1 `0.9972`.
  - URL-level FPR: `0 / 888 = 0.00%` (95% Wilson CI `[0.00%, 0.4307%]`).
  - Domain-level FPR: `0 / 875 = 0.00%` (95% Wilson CI `[0.00%, 0.4371%]`).
- **Malicious (`n = 1,069` URLs / `365` domains):** Precision `1.0000`, Recall `0.9953`, F1 `0.9977`.
  - URL-level FNR: `5 / 1,069 = 0.4677%` (95% Wilson CI `[0.1999%, 1.0902%]`).
  - Domain-level FNR: `2 / 365 = 0.5479%` (95% Wilson CI `[0.1504%, 1.9756%]`).
- **Overall:** Accuracy `0.9974`, Macro F1 `0.9974`, Brier `0.001752`, ECE `0.004663`.

## 2. Exact Sample-Size Calculation for `FPR <= 0.10%`
Using the Wilson score 95% upper confidence bound ($z = 1.96$) when $k = 0$ false positives are observed:
$$\text{UCB}_{95\%}(k=0, n) = \frac{z^2}{n + z^2} \le 0.0010 \implies n \ge \frac{z^2 (1 - 0.0010)}{0.0010} = \frac{3.8416 \times 0.999}{0.001} = 3,837.76 \implies n \ge 3,838$$
- **Assumptions:** Independent Bernoulli trials (domain-clustered at 1 URL per registrable domain) and `0` observed FPs. With $n = 875$ domains, $\text{UCB}_{95\%} = \frac{1.96^2}{875 + 1.96^2} = 0.004371$ (`0.4371% > 0.10%`).
