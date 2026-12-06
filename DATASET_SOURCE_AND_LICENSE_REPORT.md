# ScamShield Phase 9 — Dataset Source & License Report

All records in `scamshield-intelligence/` carry `evidence_source`, `source_reference`, `source_license`, `collection_timestamp`, `verification_timestamp`, and `review_status`. Full source metadata is recorded in `scamshield-intelligence/quality/dataset_sources.csv`.

| Source ID | Source Name | License | Trust Tier | Clean Records |
|---|---|---|---|---:|
| `tranco_top_1m` | Tranco Research Top 1M Snapshot | Open Research Data | `candidate_only` (`LIKELY_LEGITIMATE`) | 5,933 |
| `scamshield_verified_institutional_registry` | ScamShield Verified Institutional & Auth URL Corpus (+ Phase 7.5 FRR) | ScamShield Project Open Source | `authoritative` (`CONFIRMED_LEGITIMATE`) | 97 |
| `mitchellkrogza_phishing` | Mitchell Krogza Phishing.Database Snapshot | MIT | `authoritative_threat_feed` (`CONFIRMED_MALICIOUS`) | Included in 6,306 |
| `openphish_feed` | OpenPhish Community Feed Snapshot | CC-BY-NC 4.0 | `authoritative_threat_feed` (`CONFIRMED_MALICIOUS`) | Included in 6,306 |
| `scamshield_malicious_fixtures` | ScamShield Controlled Malicious & Lookalike Fixtures | ScamShield Project Open Source | `authoritative_fixture` (`CONFIRMED_MALICIOUS`) | 7 |

**Compliance Notes:** Reproducible local snapshots only; no CAPTCHA, authentication, paywall, or rate-limit bypassing; no credentials, cookies, or user PII stored.
