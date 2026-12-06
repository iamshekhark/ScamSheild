# ScamShield Phase 9.5 — Runtime Shadow Isolation Audit

**Audit Mode:** Read-Only Inspection

1. **`ml/artifacts/registry.json`:** `active_version: null` and `production_active: false` for all tasks (`email`, `url`, `ocr`, `message`, `website_content`).
2. **Shadow Joblib Artifacts (`url_model_url-model-v3.*.0-shadow.joblib`):** All have `production_active: false` and `shadow_only: true`.
3. **Extension Runtime (`extension/rules.js`, `extension/background.js`):**
   - `combineWithMl` keeps all models with `is_production_ready !== true` strictly in shadow mode (`shadow_only: true`), attaching diagnostics without mutating `risk_score` or `risk_level`.
   - `mergeLayeredResults` caps any uncorroborated ML-only `CRITICAL` verdict to `MEDIUM (<= 55)` and `should_block: false`.
   - Missing/unavailable models return `model_confidence: null` and `confidence_level: "unavailable"`.
4. **Evidence Fusion (`ml/phase9/evidence_fusion.py`):** Returns 6 separate fields, marks incomplete/uncertain PaaS URLs `UNVERIFIED_INCOMPLETE` (never `SAFE`), and never flags a site based on provider identity alone.
5. **Live Deployment Uncertainty:** Live hosted Chrome Web Store / Supabase production deployments were not inspected in this local read-only audit.
