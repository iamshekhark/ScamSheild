# ScamShield Phase 9.2 — Final Assessment

**Status:** **PARTIAL_IMPROVEMENT_SHADOW_ONLY** (Untouched test FNR improved from `0.4677%` to `0.3742%` with `0.00%` FPR and `0/18` Phase 5 FPs, and evidence fusion resolves all 5 FN cases when DOM/threat-intel is available; however, URL-only ML still exhibits `5/8` FPs on un-trained legitimate PaaS deployments).

## Summary
- **What Improved:**
  - `url-model-v3.1.0-shadow` (shadow-only) reduced untouched test FNs (`5 -> 4`, catching `ra-krxu.vercel.app/` at `0.9968`), improved Brier (`0.001632 -> 0.001404`) and ECE (`0.004907 -> 0.004353`), and preserved `0 / 888` (`0.00%`) test FPR and `0 / 18` Phase 5 FPs/FNs.
  - `ml/phase9/evidence_fusion.py` enforces 5-way signal separation, marks uncertain/uninspected PaaS URLs `UNVERIFIED_INCOMPLETE` instead of `SAFE`, and escalates external-credential-form phishing to `HIGH (75)` without penalizing PaaS hosting alone.
- **Remaining Limitation:**
  - Because `scamshield-intelligence/` quarantined legitimate PaaS domains (`vercel.app`, `framer.website`, `github.io`) into `unverified_domains.csv` while keeping malicious PaaS URLs in `verified_phishing_urls.csv`, URL-only `char_wb` models still over-index on `.vercel.app`/`.framer.website`/`.github.io` (`5/8` FPs on legitimate PaaS). Training future URL/website models with verified legitimate PaaS + DOM counterexamples is required before any promotion consideration.
- **Safety:** Zero production deployments, threshold changes, DB mutations, or model activations were performed.
