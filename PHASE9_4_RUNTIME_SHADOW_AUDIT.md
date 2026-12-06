# ScamShield Phase 9.4 — Runtime Shadow Integration Audit

Verified directly in code and tests:
1. **Production Isolation:** `ml/artifacts/registry.json` has `active_version: null` and `production_active: false` for all tasks. All `url-model-v3.*.0-shadow` joblib artifacts have `production_active: false` and `shadow_only: true`.
2. **Extension Runtime (`extension/rules.js`, `extension/background.js`):** Unvalidated models (`is_production_ready !== true`) run strictly in shadow mode (`shadow_only: true`); uncorroborated ML-only `CRITICAL` verdicts cap at `MEDIUM (<= 55)` and `should_block: false`.
3. **Evidence Fusion (`ml/phase9/evidence_fusion.py`):** Incomplete/uncertain inspections return `UNVERIFIED_INCOMPLETE` (never `SAFE`), missing models return `null` / `"unavailable"`, provider identity alone never flags a site, and human review remains authoritative.
