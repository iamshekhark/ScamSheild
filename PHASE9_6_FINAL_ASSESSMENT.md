# ScamShield Phase 9.6 — Final Assessment

**Final Status:** `DATASET_PROTOCOL_PARTIALLY_REPAIRED`

## What Was Repaired & Verified
- **Original Evidence Preserved:** `scamshield-intelligence/phase9_6/inventory_sha256.json` hashed all Phase 9.0–9.5 files; zero original datasets, artifacts, or reports were modified.
- **Grouping & Leakage Repaired:** `ml/phase9_6/grouping.py` separates `registrable_domain`, `hosting_provider`, `tenant_identifier`, and `evaluation_group_id`. New splits (`train`: `7,132`, `calibration`: `1,395`, `dev_val`: `1,605`, `locked_final_test`: `30`, `provider_heldout_eval`: `12`) have **0** cross-split domain, tenant, URL, or near-duplicate leakage (`4/4` tests passed in `test_phase9_6_protocol.py`).
- **Contamination & FN Preservation:** `1,960` historical exploratory/contaminated records are preserved in `contamination_register.csv`, and the 2 Phase 9.5 FNs are isolated in `historical_fn_regression.csv`.
- **No Model Training / Deployment:** Zero models were trained, tuned, calibrated, or promoted.

## What Remains Incomplete
- **Insufficient Uncontaminated `locked_final_test` Volume:** Retiring the contaminated `1,957` historical test set left only **`30`** (`20` legitimate) genuinely uncontaminated, uninspected local records for `locked_final_test.csv` — far below the **`n >= 3,838`** independent legitimate domains needed to statistically establish `FPR <= 0.10%` (two-sided 95% Wilson CI). Collecting fresh, independently verified legitimate & malicious URLs outside existing snapshots is required before final validation can resume.
