# ScamShield Phase 9 — Legitimate Domain & URL Dataset Report

**Dataset Root:** `scamshield-intelligence/`  
**Dataset Version:** `9.0.0`

## 1. Dataset Composition

| File | Records | Description |
|---|---:|---|
| `legitimate/legitimate_domains.csv` | 5,927 | PSL-unique legitimate & likely-legitimate registrable domains |
| `legitimate/legitimate_urls.csv` | 6,030 | Canonicalized legitimate URLs (`97` `CONFIRMED_LEGITIMATE`, `5,933` `LIKELY_LEGITIMATE`) |
| `legitimate/verified_subdomains.csv` | — | Verified official subdomains & Phase 7.5 hard-negatives |
| `legitimate/official_login_and_oauth.csv` | — | Official login, OAuth2/OIDC, password-reset, and account dashboards |
| `legitimate/legitimate_checkout_and_payment.csv` | — | Official payment gateways & banking portals (Paytm, Razorpay, Stripe, PayPal, SBI, HDFC, ICICI) |
| `legitimate/legitimate_support_sites.csv` | — | Official support & help portals (Apple, Google, Microsoft, Mozilla, Netflix, UiPath) |
| `legitimate/government_and_education_sites.csv` | — | Official `.gov`, `.gov.in`, `.gov.uk`, `.edu`, `.ac.in`, `.ac.uk`, `.int` portals |
| `legitimate/developer_and_documentation_sites.csv` | — | Official developer docs, cloud dashboards, and software repositories |
| `legitimate/ecommerce_and_marketplace_sites.csv` | — | Official e-commerce & marketplace portals (Amazon, Flipkart, eBay, Shopify, Rakuten) |
| `malicious/verified_phishing_urls.csv` + `verified_malware_urls.csv` + `brand_impersonation.csv` + `credential_harvesting_fixtures.csv` | 6,306 | `CONFIRMED_MALICIOUS` URLs & controlled adversarial fixtures |

## 2. Labeling Policy
- **Popularity is not proof of safety:** Tranco Top 1M domains (`5,933` clean URLs) are labeled **`LIKELY_LEGITIMATE`** (`confidence_in_label = 0.80`) after cross-checking against threat feeds and shared-hosting/shortener lists.
- **Verified institutional URLs:** Only human-curated official domains/URLs with explicit `domain_ownership_evidence` (`97` URLs across all 12 categories and 20 URL patterns) are labeled **`CONFIRMED_LEGITIMATE`**.
- **Uncertain records excluded from training:** Shared hosting/shorteners (`24` records -> `UNKNOWN`) and cross-feed conflicts (`41` records -> `CONFLICTING_EVIDENCE`) are quarantined in `scamshield-intelligence/quality/`.
