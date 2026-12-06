# ScamShield Phase 9.7 — Deduplication & Leakage Report

- **Exclusion Log:** `scamshield-intelligence/phase9_7/exclusion_log.csv` (SHA-256 `f213d3e0ea00e574...`).
- **Cross-Split Isolation:** Verified `0` overlap between `phase9_7` outputs and Phase 9.6 (`train.csv`, `calibration.csv`, `dev_val.csv`, `locked_final_test.csv`, `provider_heldout_eval.csv`, `contamination_register.csv`, `historical_fn_regression.csv`).
- **Tests (`ml/tests/test_phase9_7_expansion.py` + `test_phase9_6_protocol.py`):** **6/6 passed** (`0.106s`).
