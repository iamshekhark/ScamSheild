# ScamShield Phase 9.6 — Regression Preservation

- **File:** `scamshield-intelligence/phase9_6/historical_fn_regression.csv`
- **Preserved Cases (`2`):**
  1. `https://signincorrect.framer.website/` (`openphish_feed`, `2026-10-31`, `hosting_provider: framer.website`, `evaluation_group_id: signincorrect.framer.website`)
  2. `https://caixa.seuapoioempresarial.com/` (`openphish_feed`, `2026-10-31`, `hosting_provider: independent_domain`, `evaluation_group_id: seuapoioempresarial.com`)
- **Usage Policy:** Both records are permanently excluded from `locked_final_test.csv` (verified by `test_provenance_completeness_and_fn_isolation`) and reserved strictly as a historical regression suite to verify DOM/evidence-fusion coverage.
