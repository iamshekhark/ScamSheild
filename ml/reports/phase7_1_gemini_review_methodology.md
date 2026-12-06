# Phase 7.1: Two-Stage Gemini Review Methodology

## Reducing Confirmation Bias
To prevent the shadow model's prediction or probability from anchoring the AI reviewer, `reviewShadowObservationWithGemini` enforces a strict two-stage pipeline:

### Stage A — Independent Blind Evidence Assessment
- **Inputs Provided:** `privacy_safe_url`, `registrable_domain`, `inspection_completeness`, `page_extraction_status`, `html_dom_extraction_status`, `redirect_count`, `reputation_output`, `deterministic_rule_ids`, `extracted_text_indicators`, and `html_dom_evidence` (all redacted).
- **Inputs Withheld:** `website_v1_2_output`, `website_v1_1_output`, `url_model_output`, `predicted_label`, `calibrated_probability`, and `disagreement_category`.
- **Categories:** `LIKELY_LEGITIMATE`, `LIKELY_PHISHING`, `LIKELY_SCAM`, `SUSPICIOUS_UNCERTAIN`, `INSUFFICIENT_EVIDENCE`.
- **Epistemic Guardrails:** System prompt prohibits treating suspicious URLs alone as proof of maliciousness, HTTPS as proof of legitimacy, unfamiliar domains as proof of scam, or legitimate brand names as proof of authenticity.

### Stage B — Shadow Prediction Comparison
- **Inputs Provided:** Validated Stage A output + shadow model outputs (`website_v1_2_output`, `website_v1_1_output`, `url_model_output`, `disagreement_category`, `production_verdict`, `production_score`, `evidence_provenance`).
- **Comparison Outcomes:** `AGREEMENT`, `POSSIBLE_FALSE_POSITIVE`, `POSSIBLE_FALSE_NEGATIVE`, `CATEGORY_DISAGREEMENT`, `UNCERTAIN`, `INSUFFICIENT_EVIDENCE`.
- **Error Classification:** `NONE | FALSE_POSITIVE | FALSE_NEGATIVE | UNKNOWN`, plus `possible_model_weaknesses` and `recommended_follow_up`.
