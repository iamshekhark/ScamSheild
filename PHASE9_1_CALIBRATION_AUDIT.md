# ScamShield Phase 9.1 — Confidence Calibration Audit

1. **Strict Split Isolation:** Platt (`sigmoid`) calibration for `url-model-v3.0.0-shadow` was fitted exclusively on `calibration_val` (`n = 1,735`, `0` domain overlap with `train` or `test`). The untouched `independent_test` (`n = 1,957`) was never used for calibration or threshold tuning.
2. **Calibration Metrics:**
   - Calibration split (`n = 1,735`): `Brier = 0.003393`, `ECE = 0.002817`.
   - Independent test split (`n = 1,957`): `Brier = 0.001632`, `ECE = 0.004907`.
   - Legitimate test probability bound: `max(p_threat | legitimate) = 0.195659` (well below `0.50`).
3. **99% Confidence Artifact Explained:** The earlier `99%` confidence on `account.uipath.com` came from `extension/models/url_classifier.json` (`2.1.0`, `temperature = 0.7315 < 1.0`) formatting raw uncapped `maxProb` (`rules.js`) on an overfitted 29-sample model. That model is now locked to shadow-only (`is_production_ready: false`).
4. **Missing Execution Handling:** Missing or unavailable models return `model_confidence: null`, `confidence_level: "unavailable"`, and never fabricate confidence.
