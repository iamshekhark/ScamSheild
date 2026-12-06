# ScamShield Phase 9.6 — Contamination Register

**Machine-Readable Register:** `scamshield-intelligence/phase9_6/contamination_register.csv`  
**Total Historical Records Preserved & Marked:** `1,960` (`1,957` historical `test_idx` + `3` specific Phase 9.3 overlap entries).

1. **Train/Cal Domain Overlap:** `tailwindcss.com` (`historical_exploratory_only`).
2. **Train/Test Domain Overlap & Indirect Test Feedback:** `https://signincorrect.framer.website/` (`quarantined_historical_regression_only`).
3. **Indirect Test-Set Feedback (Phase 9.1/9.2 FN Inspection):** `https://caixa.seuapoioempresarial.com/`, `https://www.slp.gdmaoka.com/`, `https://www.wlu.gdmaoka.com/`, `https://ra-krxu.vercel.app/` (`quarantined_historical_regression_only`).
4. **Provider-Suffix Overlap in `paas16`:** `netlify.app` (`nuxt-content-docs.netlify.app`), `framer.website` (`creative-studio.framer.website`).
5. **Retired Historical Test Set:** All `1,957` `phase9_test_idx` URLs are marked `historical_exploratory_only` and excluded from `locked_final_test.csv`.
