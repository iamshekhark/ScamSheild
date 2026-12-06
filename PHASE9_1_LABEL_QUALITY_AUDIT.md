# ScamShield Phase 9.1 — Label Quality Audit

**Source:** `ml/reports/phase9_1_audit_data.json`

## 1. Legitimate Dataset Breakdown (`scamshield-intelligence/legitimate/`)
- **Total Unique Registrable Domains (`legitimate_domains.csv`):** `5,927`
- **Total Legitimate URLs (`legitimate_urls.csv`):** `6,030`

| Label | Count | Share | Source Breakdown | Verification Evidence |
|---|---:|---:|---|---|
| **`CONFIRMED_LEGITIMATE`** | **97** | **1.61%** | `85` institutional registry + `12` Phase 7.5 FRR | Human-curated domain ownership & path evidence |
| **`LIKELY_LEGITIMATE`** | **5,933** | **98.39%** | `5,933` `tranco_top_1m` snapshot | Popularity ranking only (after threat-feed & shared-host filtering) |

## 2. Integrity Checks
- **Tranco candidates falsely marked `CONFIRMED_LEGITIMATE`:** **`0`** (all 5,933 remain `LIKELY_LEGITIMATE`).
- **Legitimate records sharing `registrable_domain` with `malicious/*.csv`:** **`0`** (all 41 cross-feed conflicts were quarantined into `quality/conflicting_labels.csv` as `CONFLICTING_EVIDENCE`, and 24 shared-hosting/shortener domains were quarantined into `quality/unverified_domains.csv` as `UNKNOWN`).
- **Subdomain & Path Evidence:** Only the `97` `CONFIRMED_LEGITIMATE` records carry per-subdomain/per-path verification; the `5,933` `LIKELY_LEGITIMATE` records are root-URL popularity candidates and cannot verify arbitrary subpaths.
