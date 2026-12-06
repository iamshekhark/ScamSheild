# ScamShield — UiPath False Positive Root Cause Report

**Status:** `CONFIRMED_FALSE_POSITIVE`

## Root Causes Identified

1. **Unvalidated Experimental ML Mutating Production Risk Scores (`extension/rules.js`)**
   - `extension/models/url_classifier.json` (`model_version: "2.1.0"`) has `is_production_ready: false` and `activation_status: "disabled_insufficient_sample_size"` (29 training samples, 7 test samples, 57.14% accuracy).
   - Previously, enabling `experimental_ml` (`options.allowExperimental === true`) bypassed the production gate in `combineWithMl` and allowed this unvalidated model to inject `CRITICAL (85/100)` `ML_CLASSIFICATION_ALERT` findings.

2. **OAuth / Query-String Token Pollution in `char_wb` URL ML Input (`extension/rules.js`)**
   - `combineWithMl("url", ...)` passed the entire raw URL—including Auth0/OIDC query parameters (`?state=...&redirect_uri=...&code_challenge=...&scope=...`)—to `ScamML.predict`.
   - Percent-encodings (`%2f`, `%20`) and OAuth tokens (`code`, `login`, `account`, `redirect`) generated 144–195+ matched n-grams and drove `phishing` probability to 97–99%.

3. **Uncorroborated ML-Only `CRITICAL` Guard Gap (`extension/background.js`) & Uncapped Confidence String (`extension/rules.js`)**
   - In `mergeLayeredResults` (`extension/background.js`), the authority guard only downgraded `CRITICAL` to `MEDIUM` when `hasAnyDeterministic` was `true`, leaving ML-only alerts at `CRITICAL (85/100)`.
   - In `combineWithMl` (`extension/rules.js`), `ML_CLASSIFICATION_ALERT.reason` formatted raw uncapped `mlResult.confidence` (up to `99%`) instead of calibrated/capped `mlResult.model_confidence` (`98%`).

## Fixes Applied (Local Only)
- **`extension/rules.js`**:
  - Kept all models with `is_production_ready !== true` strictly in **shadow mode** (`shadow_only: true`, `detection_method: "rules (ml shadow)"`) even when `allowExperimental: true` is set, so diagnostics remain attached without mutating `risk_score` or `risk_level`.
  - Stripped query/hash parameters from `mlInput` for `task === "url"` (`${protocol}//${hostname}${pathname}`), while keeping full raw URL deterministic inspection in `analyzeUrl`.
  - Used calibrated `mlResult.model_confidence` for `ML_CLASSIFICATION_ALERT.reason` when a production-ready model fires.
- **`extension/background.js`**:
  - Enforced the deterministic authority guard unconditionally: any `CRITICAL` verdict without strong (`HIGH`/`CRITICAL`) deterministic evidence is capped to `MEDIUM` (`<= 55`) and `should_block: false`.

No blanket `uipath.com` whitelist was added, no global sensitivity was reduced, and no production/Supabase/threshold settings were modified.
