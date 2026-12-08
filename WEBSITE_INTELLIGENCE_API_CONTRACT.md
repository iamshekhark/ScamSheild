# Website Intelligence API Contract (`schema_version: "1.0"`)

## Endpoints (`website_intelligence/service.py`)
- `GET /health` → `{"status": "ok", "service": "scamshield-website-intelligence", "schema_version": "1.0"}`
- `POST /v1/inspect`
  - Request: `{"url": "https://example.com", "include_dynamic": false, "include_linked_pages": false}`
  - Response: `WebsiteIntelligenceReport` (strict Pydantic v2 schema, `extra="forbid"`):
    - `schema_version`: `"1.0"`
    - `inspected_at`: ISO-8601 UTC timestamp
    - `website`: `{submitted_url, final_url, hostname, registrable_domain, title, http_status, is_https, redirects}`
    - `inspection`: `{response_fetch_complete, response_truncated, static_html_analysis_complete, dynamic_content_inspected, forms_analysis_complete, iframe_analysis_complete, javascript_analysis_complete, external_destination_analysis_complete, inspection_completeness, completeness_reason, challenge_detected, challenge_type}`
    - `forms`: `ExtractedForm[]`
    - `sensitive_fields`: `ClassifiedField[]`
    - `submission_destinations`: `DestinationAnalysis[]`
    - `iframes`: `IframeMetadata[]`
    - `javascript_findings`: `Array<object>`
    - `social_engineering_findings`: `SocialEngineeringFinding[]`
    - `page_context`: `PageContextAnalysis`
    - `brand_analysis`: `BrandImpersonationAnalysis`
    - `threat_intelligence`: `{status, matches}`
    - `ml_analysis`: `{production_active: false, ...}`
    - `findings`: `EvidenceFinding[]`
    - `risk`: `{score, verdict, explanation, deterministic_rule_ids, detection_method}`
    - `plain_language_summary`: `{what_website_asks, where_info_sent, why_suspicious_or_not, what_could_not_be_verified}`
    - `limitations`: `string[]`
