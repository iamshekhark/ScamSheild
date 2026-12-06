# ScamShield Phase 9.1 — False Negative Analysis (`url-model-v3.0.0-shadow`)

All **5** false negatives (`5 / 1,069 = 0.4677%` FNR) on the untouched test split were inspected (`extension/rules.js` `analyzeUrl` also returned `[]` for all 5):

| # | URL | Registrable Domain | Ground-Truth Source | Raw Prob | Calibrated Prob | Deterministic Rules | Root Cause & Proposed Correction |
|---|---|---|---|---:|---:|---|---|
| 1 | `https://signincorrect.framer.website/` | `framer.website` | `openphish_feed` | `0.2735` | `0.2651` | `[]` (none) | Free Framer hosting (`framer.website` not flagged as multi-tenant PaaS); HTTPS root `/` URL has no path cues. Requires DOM/content + threat-intel lookup. |
| 2 | `https://www.slp.gdmaoka.com/` | `gdmaoka.com` | `openphish_feed` | `0.2836` | `0.2735` | `[]` (none) | Compromised or attacker-owned `.com` subdomain with `/` path; lexical URL features alone cannot distinguish it from benign `.com` subdomains. |
| 3 | `https://www.wlu.gdmaoka.com/` | `gdmaoka.com` | `openphish_feed` | `0.2648` | `0.2577` | `[]` (none) | Second subdomain on `gdmaoka.com` (`/` path). Requires live HTML/DOM + threat-intel corroboration. |
| 4 | `https://caixa.seuapoioempresarial.com/` | `seuapoioempresarial.com` | `openphish_feed` | `0.1721` | `0.1780` | `[]` (none) | Brazilian bank (`caixa`) impersonation in subdomain on `.com`; `caixa` is absent from `BRAND_KEYWORDS`. Add international banking brand tokens + DOM brand checks. |
| 5 | `https://ra-krxu.vercel.app/` | `ra-krxu.vercel.app` | `openphish_feed` | `0.2918` | `0.2804` | `[]` (none) | Free `vercel.app` PaaS hosting with `/` path; URL-only inspection is insufficient without page content/DOM inspection. |

**Key Takeaway:** None of these 5 FNs should be hidden by lowering thresholds; all 5 are bare-root HTTPS URLs on multi-tenant PaaS or compromised `.com` domains that require DOM/content + threat-intelligence layers.
