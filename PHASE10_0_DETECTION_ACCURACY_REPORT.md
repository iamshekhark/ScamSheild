# ScamShield Phase 10.0 — Detection Accuracy Report (Controlled Fixtures)

Evaluated on the **22-case controlled synthetic suite** (`8` legitimate, `9` malicious, `5` incomplete):

| Pipeline | TP | FP | TN | FN | Precision | Recall | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **URL-Only (`url-model-v3.2.0-shadow`)** | 5 | 0 | 8 | 4 | `100.0%` | `55.6%` | `0.0%` | `44.4%` |
| **Evidence Fusion (`evidence_fusion.py` w/ DOM)** | **9** | **0** | **8** | **0** | **`100.0%`** | **`100.0%`** | **`0.0%`** | **`0.0%`** |

- **Incomplete Inspection Safety Check (`5` cases):** `evidence_fusion.py` marked **`4 / 5`** non-PaaS uninspected URLs as `SAFE` (`incomplete_marked_safe = 4`), and `inspect-website/index.ts` similarly emits `SAFE SIGNALS DETECTED` when `completeness.state === "incomplete"` and `finalScore === 0`.
- *Note:* These metrics are from controlled synthetic fixtures only and are not combined with real-world observations.
