# ScamShield Phase 9.4 — False Negative Review (`v3.2.0-shadow`)

All 5 `v3.2.0-shadow` false negatives on `test_idx` (`n = 1,069` malicious URLs) come from `openphish_feed` (`2026-10-31`) and are bare-root `/` HTTPS URLs:

| URL | `v2.0.0` | `v3.0.0` | `v3.1.0` | `v3.2.0-shadow` | Root Cause & Fusion Status |
|---|---:|---:|---:|---:|---|
| `https://signincorrect.framer.website/` | `1.0000` | `0.2651` | `0.3661` | `0.3743` | Bare `/` PaaS URL; marked `UNVERIFIED_INCOMPLETE` without DOM, `HIGH (75)` with DOM external form. |
| `https://www.slp.gdmaoka.com/` | `1.0000` | `0.2735` | `0.3125` | `0.2311` | Obscure/compromised `.com` `/` URL; requires DOM or threat-intel feed. |
| `https://www.wlu.gdmaoka.com/` | `1.0000` | `0.2577` | `0.2975` | `0.2224` | Second subdomain on `gdmaoka.com`; requires DOM or threat-intel feed. |
| `https://caixa.seuapoioempresarial.com/` | `1.0000` | `0.1780` | `0.0108` | `0.0170` | Portuguese bank subdomain on `.com` (`/` path); requires DOM brand/form inspection. |
| `https://ra-krxu.vercel.app/` | `1.0000` | `0.2804` | `0.9968` | `0.3044` | Neutralizing `.vercel.app` reduced `v3.1.0` `0.9968` -> `0.3044` (`uncertain` band -> `UNVERIFIED_INCOMPLETE`). |
