# ScamShield Phase 9.5 — Dataset Provenance Audit

**Audit Mode:** Strictly Read-Only

| Dataset / File | Total Records | Label(s) | Origin Type | Source & Retrieval Date | License | Independent Verification & Caveats |
|---|---:|---|---|---|---|---|
| `legitimate/legitimate_urls.csv` (Tranco subset) | 5,933 | `LIKELY_LEGITIMATE` | Imported ranking snapshot | `tranco_top_1m` (`2026-10-31`) | Open Research Data | Popularity ranking only; **not** independent safety/path proof. Quarantined `24` PaaS/shortener (`UNKNOWN`) & `41` cross-feed (`CONFLICTING_EVIDENCE`). |
| `legitimate/legitimate_urls.csv` (Curated subset) | 97 | `CONFIRMED_LEGITIMATE` | Curated institutional + Phase 7.5 FRR | `scamshield_verified_institutional_registry` (`85`), `scamshield_phase7_5_frr` (`12`) | ScamShield Open Source | Human-curated domain ownership & path evidence. |
| `malicious/verified_phishing_urls.csv` + `verified_malware_urls.csv` | 6,299 | `CONFIRMED_MALICIOUS` | Historical threat feeds | `mitchellkrogza_phishing`, `openphish_feed` (`2026-10-31`) | MIT / CC-BY-NC 4.0 | Feed-verified; includes `258` PaaS URLs (`pages.dev: 172`, `github.io: 37`, `vercel.app: 21`, etc.). |
| `malicious/brand_impersonation.csv` + `credential_harvesting_fixtures.csv` | 7 | `CONFIRMED_MALICIOUS` | Controlled adversarial fixtures | `scamshield_malicious_fixtures` (`2026-12-04`) | ScamShield Open Source | Manually constructed fixtures (never counted as real-world evidence). |
| `shared_hosting/shared_hosting_dataset.csv` | 43 (`40` legit / `3` `UNKNOWN`) | `CONFIRMED_LEGITIMATE` / `UNKNOWN` | Curated PaaS deployments | `scamshield_phase9_3_shared_hosting_corpus` (`2026-12-04`) | ScamShield Open Source | Human-curated; `3` `UNKNOWN` excluded from training. |
| `shared_hosting/new_independent_paas_eval.csv` | 16 (`10` legit / `6` mal) | `CONFIRMED_LEGITIMATE` / `CONFIRMED_MALICIOUS` | Curated held-out PaaS eval | `scamshield_phase9_3_independent_paas_eval` (`2026-12-04`) | ScamShield Open Source | Curated held-out set (`10` legit PaaS, `6` malicious PaaS fixtures). |
| `fixtures/phase9_2_shared_hosting_fixtures.csv` | 17 (`8` legit / `9` mal) | `CONFIRMED_LEGITIMATE` / `CONFIRMED_MALICIOUS` | `5` OpenPhish + `12` controlled fixtures | `openphish_feed` + Phase 9.2 fixtures | Mixed | Controlled evaluation fixtures; not real-world population sample. |
