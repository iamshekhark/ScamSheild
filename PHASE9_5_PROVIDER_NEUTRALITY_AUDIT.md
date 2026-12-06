# ScamShield Phase 9.5 — Provider-Neutrality Audit

Source classes are strictly separated — synthetic probes and controlled fixtures are **not** counted as real-world evidence:

1. **Historical Feed URLs (Real Malicious PaaS in `test_idx`, `n = 30`):**
   - `pages.dev`: `22` (`0` FN), `github.io`: `4` (`0` FN), `web.app`: `1` (`0` FN), `vercel.app`: `2` (`1` FN: `https://ra-krxu.vercel.app/` at `0.3044`; `http://www.ra-krxu.vercel.app/` caught at `0.9991`), `framer.website`: `1` (`1` FN: `0.3743`).
2. **Curated Held-Out PaaS Set (`new_independent_paas_eval.csv`, `n = 16`):**
   - `vercel.app` (`0/2` legit FP, `0/1` mal FN), `netlify.app` (`0/1` FP, `0/1` FN), `pages.dev` (`0/1` FP, `1/1` FN), `firebaseapp.com` (`0/1` FP), `web.app` (`0/1` FP, `0/1` FN), `framer.website` (`1/2` FP, `0/1` FN), `github.io` (`1/2` FP, `0/1` FN).
3. **Synthetic Tenant Probes (`3` benign + `3` malicious per provider):**
   - `v3.2.0-shadow` had `0/3` benign FPs on 5 providers (`max_prob <= 0.2188`), `1/3` borderline FP on `github.io` (`0.5703`), and `0/3` malicious FNs across all 6 providers (`min_prob >= 0.6082`).
4. **Conclusion:** Probe and small-sample results are encouraging but **cannot prove provider neutrality at scale** without `>= 100` independently verified real legitimate deployments per provider.
