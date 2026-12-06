# ScamShield Phase 9.2 — False Negative Root Cause Analysis

All 5 confirmed false-negative records from `openphish_feed` (collected `2026-10-31T00:00:00Z`) share the same structural profile: bare-root `/` HTTPS URLs (`path_length = 1.0`, `query_length = 0.0`, `is_https = 1.0`, `is_ip_host = 0.0`, `is_punycode = 0.0`, `is_risky_tld = 0.0`), where `extension/rules.js` (`analyzeUrl`) also returns `[]`.

| URL | Source & Date | `v3.0.0` Raw / Cal Prob | `nnz` | Missing Features & Root Cause | DOM / Threat-Intel Fusion Outcome |
|---|---|---:|---:|---|---|
| `https://signincorrect.framer.website/` | `openphish_feed` (`2026-10-31`) | `0.2735` / `0.2651` | 71 | Multi-tenant PaaS (`framer.website`) + credential lure subdomain (`signincorrect`) not weighted as `paas_suspicious_sub`. | URL-only: `UNVERIFIED_INCOMPLETE`; with DOM external form: **`HIGH (75)`**. |
| `https://www.slp.gdmaoka.com/` | `openphish_feed` (`2026-10-31`) | `0.2836` / `0.2735` | 63 | Compromised/obscure `.com` subdomain with `/` path; zero lexical URL attack cues. | URL-only: `UNVERIFIED_INCOMPLETE`; with DOM external form: **`HIGH (75)`**. |
| `https://www.wlu.gdmaoka.com/` | `openphish_feed` (`2026-10-31`) | `0.2648` / `0.2577` | 63 | Second subdomain on `gdmaoka.com` with `/` path. | URL-only: `UNVERIFIED_INCOMPLETE`; with DOM external form: **`HIGH (75)`**. |
| `https://caixa.seuapoioempresarial.com/` | `openphish_feed` (`2026-10-31`) | `0.1721` / `0.1780` | 60 | International bank (`caixa`) impersonation in subdomain; `caixa` absent from `BRAND_KEYWORDS`. | With DOM external form: **`HIGH (75)`**. |
| `https://ra-krxu.vercel.app/` | `openphish_feed` (`2026-10-31`) | `0.2918` / `0.2804` | 52 | Short random hyphenated subdomain (`ra-krxu`) on `vercel.app` PaaS. | `v3.1.0-shadow` URL score **`0.9968`**; fusion: **`MEDIUM (55)`**. |
