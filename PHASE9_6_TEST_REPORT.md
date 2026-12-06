# ScamShield Phase 9.6 — Protocol & Integrity Test Report

- **Test Suite:** `ml/tests/test_phase9_6_protocol.py`
- **Command:** `python -m unittest ml/tests/test_phase9_6_protocol.py -v`
- **Result:** **4/4 passed, 0 failed** (`0.101s`)
- **Verified:**
  1. `test_psl_paas_idn_ip_and_malformed_grouping`: Nested subdomains, `.co.in` PSL, PaaS tenant isolation (`signincorrect.framer.website`, `app123.vercel.app`), IDN/Punycode (`bücher.example.de`), IPv4, IPv6, unknown TLD, and empty/malformed URLs.
  2. `test_zero_cross_split_leakage_and_provider_holdout`: `0` `evaluation_group_id`, `0` exact `url`, `0` `near_dup_key`, and `0` non-PaaS `registrable_domain` overlap across all 5 splits (`train`, `calibration`, `dev_val`, `locked_final_test`, `provider_heldout_eval`), plus strict isolation of held-out providers (`netlify.app`, `web.app`, `firebaseapp.com`).
  3. `test_provenance_completeness_and_fn_isolation`: All records have complete provenance fields and `historical_fn_regression.csv` is disjoint from `locked_final_test.csv`.
  4. `test_manifest_integrity_and_locked_test_guard`: SHA-256 manifest verification passes and `load_locked_final_test_path()` raises `PermissionError` during `feature_dev`.
