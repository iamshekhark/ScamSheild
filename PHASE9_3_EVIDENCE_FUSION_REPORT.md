# ScamShield Phase 9.3 — Evidence Fusion Report

**Module:** `ml/phase9/evidence_fusion.py` (`evaluate_evidence_fusion`)

- **Six Separate Outputs:** `url_model_prediction`, `website_model_prediction`, `rule_evidence`, `threat_intel_evidence`, `inspection_completeness`, and `final_risk_score`.
- **Incomplete-Inspection Guard:** Uninspected PaaS or uncertain URLs (`0.15 <= prob < 0.50`) return `inspection_completeness: "incomplete"`, `trigger_additional_inspection: true`, and `final_verdict: "UNVERIFIED_INCOMPLETE"` (never `SAFE` and never auto-escalated to `CRITICAL`).
- **Context-Aware External Credential Form Handling:** External form actions (`has_dom_login_form && external_form_action`) elevate risk to `HIGH (75)` only when corroborated by context (brand/title mismatch, coercion, suspicious URL/model signal, or unverified destination); verified SSO/OAuth external forms without mismatch remain `SAFE`.
