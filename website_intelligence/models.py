"""
Pydantic v2 data models for Website Intelligence (Phases 1 & 2).
Enforces strict validation and guarantees that raw user-entered secrets or
unbounded HTML snapshots are never stored in structured extraction outputs.
"""

from enum import Enum
from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class InspectionCompletenessStatus(str, Enum):
    COMPLETE_STATIC = "COMPLETE_STATIC"
    COMPLETE_WITH_DYNAMIC_CONTENT = "COMPLETE_WITH_DYNAMIC_CONTENT"
    PARTIAL = "PARTIAL"
    TRUNCATED = "TRUNCATED"
    BLOCKED = "BLOCKED"
    UNREACHABLE = "UNREACHABLE"
    AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
    CAPTCHA_PROTECTED = "CAPTCHA_PROTECTED"
    UNSUPPORTED_CONTENT = "UNSUPPORTED_CONTENT"
    FAILED = "FAILED"


class CompletenessInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    response_fetch_complete: bool = False
    response_truncated: bool = False
    static_html_analysis_complete: bool = False
    dynamic_content_inspected: bool = False
    forms_analysis_complete: bool = False
    iframe_analysis_complete: bool = False
    javascript_analysis_complete: bool = False
    external_destination_analysis_complete: bool = False
    inspection_completeness: InspectionCompletenessStatus = InspectionCompletenessStatus.FAILED
    static_html_status: Literal["COMPLETE", "PARTIAL", "FAILED"] = "FAILED"
    overall_inspection_status: Literal["COMPLETE", "PARTIAL", "FAILED"] = "FAILED"
    dimension_statuses: Dict[
        str,
        Literal[
            "COMPLETED",
            "PARTIAL",
            "NOT_INSPECTED",
            "NOT_ENABLED",
            "NOT_SUPPORTED",
            "UNAVAILABLE",
            "FAILED",
        ],
    ] = Field(default_factory=dict)
    completeness_reason: str = ""
    challenge_detected: bool = False
    challenge_type: Optional[str] = None


class RedirectHop(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_url: str
    to_url: str
    status_code: int


class FetchResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    submitted_url: str
    final_url: Optional[str] = None
    hostname: Optional[str] = None
    http_status: Optional[int] = None
    content_type: str = ""
    html: str = ""
    bytes_read: int = 0
    truncated: bool = False
    redirects: List[RedirectHop] = Field(default_factory=list)
    cross_domain_redirect: bool = False
    completeness: CompletenessInfo = Field(default_factory=CompletenessInfo)
    error: Optional[str] = None
    fetch_latency_ms: float = 0.0


class FormSelectOption(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = ""
    value_present: bool = False
    selected: bool = False
    disabled: bool = False


class FormButtonMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    button_type: str = "submit"
    text: str = ""
    name: Optional[str] = None
    button_id: Optional[str] = None
    aria_label: Optional[str] = None
    disabled: bool = False
    formaction: Optional[str] = None


class FormFieldsetInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    legend: str = ""
    disabled: bool = False


class FormInputMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field_index: int
    tag_name: Literal["input", "select", "textarea", "button"] = "input"
    input_type: str = "text"
    name: Optional[str] = None
    input_id: Optional[str] = None
    placeholder: Optional[str] = None
    associated_label: Optional[str] = None
    aria_label: Optional[str] = None
    aria_description: Optional[str] = None
    fieldset_legend: Optional[str] = None
    required: bool = False
    disabled: bool = False
    readonly: bool = False
    autocomplete: Optional[str] = None
    max_length: Optional[int] = None
    min_length: Optional[int] = None
    pattern: Optional[str] = None
    # Privacy rule: record only whether a pre-filled value attribute exists, NEVER its secret value
    value_present: bool = False
    options: List[FormSelectOption] = Field(default_factory=list)


class ExtractedForm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    form_identifier: str
    form_index: int
    form_name: Optional[str] = None
    form_id: Optional[str] = None
    raw_action: Optional[str] = None
    action_url: Optional[str] = None
    normalized_action_hostname: Optional[str] = None
    http_method: str = "GET"
    enctype: str = "application/x-www-form-urlencoded"
    target: Optional[str] = None
    autocomplete: Optional[str] = None
    is_relative_action: bool = True
    origin_relationship: Literal["same_origin", "cross_origin", "invalid", "not_observable"] = "same_origin"
    fieldsets: List[FormFieldsetInfo] = Field(default_factory=list)
    inputs: List[FormInputMetadata] = Field(default_factory=list)
    buttons: List[FormButtonMetadata] = Field(default_factory=list)
    hidden_field_count: int = 0
    visible_input_count: int = 0
    is_orphan_group: bool = False


class FormExtractionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    page_url: str
    page_hostname: str
    parser_backend: str = "html.parser"
    total_forms: int = 0
    forms: List[ExtractedForm] = Field(default_factory=list)
    orphan_inputs: List[FormInputMetadata] = Field(default_factory=list)
    parse_warnings: List[str] = Field(default_factory=list)


class SensitiveFieldCategory(str, Enum):
    IDENTITY = "IDENTITY"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    PASSWORD = "PASSWORD"
    OTP = "OTP"
    BANKING = "BANKING"
    PAYMENT_CARD = "PAYMENT_CARD"
    UPI = "UPI"
    GOVERNMENT_ID = "GOVERNMENT_ID"
    ADDRESS = "ADDRESS"
    PERSONAL_INFORMATION = "PERSONAL_INFORMATION"
    FILE_UPLOAD = "FILE_UPLOAD"
    UNKNOWN = "UNKNOWN"


class ClassifiedField(BaseModel):
    model_config = ConfigDict(extra="forbid")

    form_identifier: str
    field_index: int
    field_name: Optional[str] = None
    field_id: Optional[str] = None
    input_type: str
    label_or_description: Optional[str] = None
    category: SensitiveFieldCategory
    sensitivity_level: Literal["none", "low", "medium", "high"] = "none"
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: List[str] = Field(default_factory=list)
    explanation: str = ""


class DestinationClassification(str, Enum):
    SAME_ORIGIN = "SAME_ORIGIN"
    SAME_ORGANIZATION_SUBDOMAIN = "SAME_ORGANIZATION_SUBDOMAIN"
    VERIFIED_THIRD_PARTY_PROVIDER = "VERIFIED_THIRD_PARTY_PROVIDER"
    CROSS_ORIGIN_UNKNOWN = "CROSS_ORIGIN_UNKNOWN"
    SUSPICIOUS_EXTERNAL_DESTINATION = "SUSPICIOUS_EXTERNAL_DESTINATION"
    INVALID_DESTINATION = "INVALID_DESTINATION"
    NOT_OBSERVABLE = "NOT_OBSERVABLE"


class DestinationAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    form_identifier: str
    page_hostname: str
    page_registrable_domain: str
    raw_action: Optional[str] = None
    normalized_action_url: Optional[str] = None
    destination_hostname: Optional[str] = None
    destination_registrable_domain: Optional[str] = None
    classification: DestinationClassification
    third_party_provider: Optional[str] = None
    is_https: Optional[bool] = None
    suspicious_indicators: List[str] = Field(default_factory=list)
    explanation: str = ""


class SocialEngineeringFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pattern_type: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: float = Field(ge=0.0, le=1.0)
    matched_phrase: str
    explanation: str


class PageContextAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = ""
    visible_text_length: int = 0
    page_intent: Literal[
        "normal_authentication",
        "legitimate_registration",
        "routine_payment",
        "suspicious_credential_collection",
        "otp_harvesting",
        "fake_payment_verification",
        "social_engineering_coercion",
        "informational",
    ] = "informational"
    social_engineering_findings: List[SocialEngineeringFinding] = Field(default_factory=list)
    negation_guard_triggered: bool = False


class BrandImpersonationAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    brands_mentioned: List[str] = Field(default_factory=list)
    brand_visually_imitated: Optional[str] = None
    domain_impersonation_suspected: bool = False
    domain_ownership_verified: bool = False
    verified_brand: Optional[str] = None
    credential_submission_destination_suspicious: bool = False
    explanation: str = ""


class EvidenceFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    indicator_type: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    evidence_source: str
    observed_element: str
    explanation: str
    related_form_id: Optional[str] = None
    destination_hostname: Optional[str] = None
    inspection_completeness: InspectionCompletenessStatus
    timestamp: str


class WebsiteSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    submitted_url: str
    final_url: Optional[str] = None
    hostname: Optional[str] = None
    registrable_domain: Optional[str] = None
    title: str = ""
    http_status: Optional[int] = None
    is_https: Optional[bool] = None
    redirects: List[RedirectHop] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    score: Optional[int] = Field(default=None, ge=0, le=100)
    verdict: Literal[
        "SAFE SIGNALS DETECTED",
        "LOW RISK",
        "SUSPICIOUS",
        "HIGH RISK",
        "CRITICAL RISK",
        "UNVERIFIED_INCOMPLETE",
        "UNABLE TO INSPECT",
    ]
    explanation: str = ""
    deterministic_rule_ids: List[str] = Field(default_factory=list)
    detection_method: Literal["rules", "hybrid", "unavailable"] = "rules"


class PlainLanguageSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    what_website_asks: str
    where_info_sent: str
    why_suspicious_or_not: str
    what_could_not_be_verified: str


class WebsiteIntelligenceReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    inspected_at: str
    website: WebsiteSummary
    inspection: CompletenessInfo
    forms: List[ExtractedForm] = Field(default_factory=list)
    sensitive_fields: List[ClassifiedField] = Field(default_factory=list)
    submission_destinations: List[DestinationAnalysis] = Field(default_factory=list)
    iframes: List[Dict[str, object]] = Field(default_factory=list)
    javascript_findings: List[Dict[str, object]] = Field(default_factory=list)
    social_engineering_findings: List[SocialEngineeringFinding] = Field(default_factory=list)
    page_context: PageContextAnalysis = Field(default_factory=PageContextAnalysis)
    brand_analysis: BrandImpersonationAnalysis = Field(default_factory=BrandImpersonationAnalysis)
    threat_intelligence: Dict[str, object] = Field(default_factory=dict)
    ml_analysis: Dict[str, object] = Field(default_factory=dict)
    findings: List[EvidenceFinding] = Field(default_factory=list)
    risk: RiskAssessment
    plain_language_summary: PlainLanguageSummary
    limitations: List[str] = Field(default_factory=list)
