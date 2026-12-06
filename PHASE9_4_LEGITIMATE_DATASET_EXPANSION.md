# ScamShield Phase 9.4 — Legitimate Dataset Expansion Audit

- **Untouched Legitimate Test Domains (`test_idx`):** `875` unique registrable domains (`888` URLs).
- **Additional Unseen Non-PaaS Domains in Local Splits (`splits_v5_1`, `splits_v2`):** `482` unique domains (`886` total unseen domains when combined with `test_idx` deduplication).
- **Gap to Statistical Target:** Proving `FPR <= 0.10%` at 95% confidence with `0` FPs requires `>= 3,840` independent verified legitimate domains. Current offline holdings (`875` in `test_idx`) fall short of `3,840` and remain `98.39%` `LIKELY_LEGITIMATE` Tranco candidates.
