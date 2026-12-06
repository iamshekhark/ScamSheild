# ScamShield Phase 9.3 — Dataset Correction Report

**Builder:** `ml/phase9/build_shared_hosting_dataset.py`

1. **Balanced Training & Calibration Pool (`scamshield-intelligence/shared_hosting/shared_hosting_dataset.csv`):**
   - **40** `CONFIRMED_LEGITIMATE` deployments across GitHub Pages (`8`), Vercel (`8`, including `/auth/login` and `/account`), Framer (`6`), Netlify (`5`), Cloudflare Pages (`5`, including `/login`), Firebase Hosting (`5`), and custom shared-hosting domains (`3`).
   - **3** `UNKNOWN` uncertain deployments quarantined and excluded from supervised training.
2. **Held-Out Independent PaaS Evaluation Set (`scamshield-intelligence/shared_hosting/new_independent_paas_eval.csv`):**
   - **16** unseen URLs (`10` `CONFIRMED_LEGITIMATE` + `6` `CONFIRMED_MALICIOUS`) across Vercel, Framer, GitHub Pages, Netlify, Cloudflare Pages, and Firebase Hosting, with **0** overlap against training or the 17 Phase 9.2 fixtures.
