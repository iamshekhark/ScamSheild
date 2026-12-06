# ScamShield Phase 9.5 — Final Assessment

**Final Status:** `DATASET_INTEGRITY_ISSUES_FOUND`

## Evidence Supporting This Status
1. **Split & Domain Leakage Found (`PHASE9_5_SPLIT_LEAKAGE_AUDIT.md`):**
   - `tailwindcss.com` overlapped between `train` and `cal` (`1` domain).
   - `framer.website` overlapped between `train` (`shared_hosting_dataset.csv`) and `test` (`signincorrect.framer.website/`) because PaaS suffixes were not treated as public suffixes during grouping.
   - `netlify.app` and `framer.website` overlapped between `train|cal` and `new_independent_paas_eval.csv` at the `registrable_domain` level.
   - Indirect test-set feedback occurred when Phase 9.1 inspected `test_idx` FNs to design `features_v3_1.py` / `features_v3_2.py`.
2. **Dataset Provenance & Size Limits (`PHASE9_5_DATASET_PROVENANCE_AUDIT.md`, `PHASE9_5_STATISTICAL_RECALCULATION.md`):**
   - `98.39%` (`5,933 / 6,030`) of `legitimate_urls.csv` are Tranco popularity candidates (`LIKELY_LEGITIMATE`), not independently verified URLs.
   - `n = 875` independent legitimate test domains yields 95% Wilson UCB `0.4371% > 0.10%` (requires `n >= 3,838` independent domains at $k = 0$, $z = 1.96$).
3. **Runtime Shadow Isolation Verified (`PHASE9_5_RUNTIME_ISOLATION_AUDIT.md`):** No shadow isolation defects were found locally (`active_version: null`, `production_active: false`, `shadow_only: true`).
