# ScamShield Phase 9.1 — Domain Statistical Independence Audit

**Source:** `ml/reports/phase9_1_audit_data.json` (`v3.0.0-shadow` untouched test split)

## 1. Test Split Domain Clustering
- **Legitimate Test URLs:** `888`
- **Unique Legitimate Registrable Domains (Independent Domain Groups):** `875`
- **Domains with Multiple Test URLs:** `12` (`11` domains with 2 URLs, `1` domain with 3 URLs; e.g., `auth0.com: 2`, `atlassian.com: 2`, `indianrail.gov.in: 2`, `nhs.uk: 2`, `canada.ca: 2`, `harvard.edu: 2`, `nodejs.org: 2`, `amazon.in: 2`, `netflix.com: 2`, `rakuten.co.jp: 2`)
- **Domains with Single Test URL:** `863`
- **Train / Cal / Test Domain Overlap:** `0`

## 2. URL-Level vs Cluster-Aware (Domain-Level) FPR

| Unit of Analysis | False Positives | Denominator | Observed FPR | 95% Wilson Confidence Interval |
|---|---:|---:|---:|---|
| URL-level | 0 | 888 | `0.00%` | `[0.00%, 0.4307%]` |
| **Domain-cluster level** | **0** | **875** | **`0.00%`** | **`[0.00%, 0.4371%]`** |

## 3. Additional Unseen Local Domains
- Only **`490`** additional unique legitimate registrable domains exist in local `splits_v5_1/website_test.json` and `splits_v2/url_test.json` outside `v3.0.0-shadow` train/cal (`875 + 490 = 1,365 < 3,840`).
- Therefore, **`<= 0.10%` FPR cannot be statistically established** offline without collecting `>= 3,840` independent, verified legitimate domains.
