# ScamShield Phase 9.3 — Shared Hosting Audit

**Source:** `ml/reports/phase9_3_audit_17.json` & `scamshield-intelligence/fixtures/phase9_2_shared_hosting_fixtures.csv`

## 1. Root Cause of Shared-Hosting Bias (`258 : 0` Class Skew)
In `scamshield-intelligence/`:
- `verified_phishing_urls.csv` contained **258** malicious PaaS URLs (`pages.dev: 172`, `github.io: 37`, `vercel.app: 21`, `000webhostapp.com: 17`, `blogspot.com: 5`, `workers.dev: 2`, `framer.website: 1`, `netlify.app: 1`, `web.app: 1`, `firebaseapp.com: 1`).
- `legitimate_urls.csv` contained **0** legitimate PaaS URLs (all 11 root PaaS entries from Tranco were quarantined into `unverified_domains.csv`).
- Consequently, `v2.0.0` flagged **7/8** legitimate PaaS fixtures (`1.0000`), `v3.0.0-shadow` flagged **4/8**, and `v3.1.0-shadow` flagged **5/8** (`0.6206–0.9998`, e.g., `rust-lang.github.io/book/` at `0.9998`).
