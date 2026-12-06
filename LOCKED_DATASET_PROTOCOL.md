# ScamShield — Phase 2: Locked Dataset Protocol

**Date:** 2026-12-06  
**Protocol Reference:** `scamshield-intelligence/phase9_6/phase9_6_split_manifest.json` (`protocol_version: 9.6.0`)

---

## 1. Frozen Split Manifest & SHA-256 Checksums (Verified 2026-12-06)

| Role | File Path | Records | Eval Groups | SHA-256 |
|---|---|---:|---:|---|
| **Training** | `scamshield-intelligence/phase9_6/train.csv` | 7,132 | 4,948 | `6173d38f0ef5a946b3d1417d6d7903a03e0d16ee0f4ce5c5787634ca8e03b910` |
| **Validation** | `scamshield-intelligence/phase9_6/dev_val.csv` | 1,605 | 1,061 | `6a39c7ff8544fb07e29a8261de8176347a8877253c0cc9cb1b798d3630d9c610` |
| **Calibration** | `scamshield-intelligence/phase9_6/calibration.csv` | 1,395 | 1,060 | `c0bcb9e72b3d60a30adf1c634d9c678fd37396f6c57ec1294487e1c7ef9b7f4e` |
| **Locked Final Test** | `scamshield-intelligence/phase9_6/locked_final_test.csv` | 30 | 30 | `1a03ba930a1da53027f76c1b6daac40ab9c7b7b1fce79da84388206135f1b6ab` |
| **Provider-Held-Out Test** | `scamshield-intelligence/phase9_6/provider_heldout_eval.csv` | 12 | 12 | `e00ba447be0c62d51906d5a7110d1ef369acc0334a5b596b4fb42999e5415bbd` |

---

## 2. Protocol Rules Enforced
1. **Domain & Tenant Grouping**: Splits are partitioned by `evaluation_group_id` (registrable domain for standard hosts; tenant subdomain for multi-tenant PaaS hosts). Zero `evaluation_group_id` overlap exists across any pair of splits.
2. **Provider-Held-Out Separation**: `firebaseapp.com`, `netlify.app`, and `web.app` are held out exclusively in `provider_heldout_eval.csv` (`12` rows).
3. **Time-Based Split Limitation**: Although `retrieval_date` is recorded on all rows, it reflects feed snapshot ingestion dates rather than independent longitudinal capture windows; therefore, a true temporal out-of-time test set is **not** claimed.
4. **Synthetic & Popularity-Proxy Guardrails**:
   - `locked_final_test.csv` is frozen prior to baseline comparison and training. It is never used for feature selection, hyperparameter tuning, or calibration.
   - Because `locked_final_test.csv` includes `1` `synthetic_seed` row and `14` `tranco_top_1m` (`LIKELY_LEGITIMATE`) rows, Phase 7 reports both aggregate `locked_final_test.csv` (`N=30`) and real-only (`N=29`, excluding `synthetic_seed`) metrics, and separately reports synthetic stress fixtures (`tests/phase7_5_frr_dataset.json`, `url_holdout_benchmark.json`).
   - No records were fabricated or deleted.
