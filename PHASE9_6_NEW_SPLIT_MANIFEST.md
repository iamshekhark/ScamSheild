# ScamShield Phase 9.6 — New Split Manifest

**Manifest:** `scamshield-intelligence/phase9_6/phase9_6_split_manifest.json`  
**Guard:** `ml/phase9_6/locked_test_guard.py` (blocks `locked_final_test.csv` access unless `mode="final_evaluation"` and `SCAMSHIELD_FINAL_EVAL=1`).

| Split | Records | Unique Groups | Label Breakdown | SHA-256 (prefix) |
|---|---:|---:|---|---|
| `train.csv` | `7,132` | `4,948` | `72` `CONFIRMED_LEGITIMATE`, `3,544` `LIKELY_LEGITIMATE`, `3,516` `CONFIRMED_MALICIOUS` | `6173d38f0ef5a946...` |
| `calibration.csv` | `1,395` | `1,060` | `22` `CONFIRMED_LEGITIMATE`, `744` `LIKELY_LEGITIMATE`, `629` `CONFIRMED_MALICIOUS` | `c0bcb9e72b3d60a3...` |
| `dev_val.csv` | `1,605` | `1,061` | `19` `CONFIRMED_LEGITIMATE`, `763` `LIKELY_LEGITIMATE`, `823` `CONFIRMED_MALICIOUS` | `6a39c7ff8544fb07...` |
| `locked_final_test.csv` | `30` | `30` | `20` `LIKELY_LEGITIMATE`, `10` `CONFIRMED_MALICIOUS` | `1a03ba930a1da530...` |
| `provider_heldout_eval.csv` | `12` | `12` | `10` `CONFIRMED_LEGITIMATE`, `2` `CONFIRMED_MALICIOUS` (`netlify.app`, `web.app`, `firebaseapp.com`) | `e00ba447be0c62d5...` |

**Honest Limitation:** Because the `1,957` historical `test_idx` records were retired as exploratory-only and `splits_v5_1`/`splits_v2` largely overlapped `train`/`calibration`/`dev_val`, only **`30`** genuinely uncontaminated, uninspected records (`20` legitimate) exist locally for `locked_final_test.csv`.
