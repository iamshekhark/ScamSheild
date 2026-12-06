# Phase 7.5: Final Assessment

## Final Status
**FRR IMPROVED — REGRESSION PASSED**

## Summary Metrics (`tests/phase7_5_frr_dataset.json`)
1. **Original FPR / FRR:** Website `6.67%` (`1/15`), Email `50.00%` (`3/6`), Message `33.33%` (`2/6`), Payment `0.00%` (`0/4`).
2. **New FPR / FRR:** Website `0.00%` (`0/15`, 95% CI `[0%, 20.39%]`), Email `0.00%` (`0/6`, 95% CI `[0%, 39.03%]`), Message `0.00%` (`0/6`, 95% CI `[0%, 39.03%]`), Payment `0.00%` (`0/4`, 95% CI `[0%, 48.99%]`).
3. **Confirmed Legitimate Samples in Dataset:** `31` (`15` Website + `6` Email + `6` Message + `4` Payment).
4. **Confirmed Malicious Controls in Dataset:** `21` (`8` Website + `4` Email + `5` Message + `4` Payment).
5. **False Positives Fixed:** `6` (`web-legit-07`, `email-legit-01/03/06`, `msg-legit-02/03`).
6. **New False Negatives:** `0` (`pay-mal-04` FN was also fixed → `0` total FNs across all 4 modalities).
7. **Changes by Module:** `extension/rules.js` (brands, email negation/urgency context, OTP link context, courier negation, payment OTP, deduplication) and `supabase/functions/_shared/detectionEngine.ts` (brands, OTP link context, courier negation).
8. **ML Thresholds Evaluated:** `0.40–0.80` on `website_validation.json` (`n=1,829`); `v1.1.0` (`0.10%` FPR at `0.65`) and `v1.2.0` (`0.10%` FPR at `0.50`) left unchanged in shadow mode.
9. **Confidence Intervals:** Given the small controlled hard-negative sample sizes (`n=4` to `n=15` per modality), 95% Wilson CIs are wide (`[0%, 20.39%]` to `[0%, 48.99%]`), while every observed FP in the benchmark dropped to `0` (`6/6` fixed) with `0` new FNs.
10. **Regression:** `90/90` active Node tests (`2` live-key tests skipped) + `31/31` Python ML tests passing.
11. **Remaining Risks:** Live real-world FRR depends on accumulating human-reviewed production/staging observations; new legitimate brand subdomains not yet in `VERIFIED_BRAND_REGISTRY` should be added via registry updates rather than substring matching.
