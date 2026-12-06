"""
ScamShield Phase 5.5 — Versioned Shadow Feature & Output Contract
Contract ID: shadow-feature-contract-v1
Strictly validates pre-extracted privacy-minimized features and model outputs.
"""

from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

FEATURE_CONTRACT_VERSION = "shadow-feature-contract-v1"
OBSERVATION_SCHEMA_VERSION = "shadow-obs-v1.0.0"

ALLOWED_URL_MODELS = ("url-model-v1.0.0",)
ALLOWED_WEBSITE_MODELS = (
    "website-content-model-v1.1.0",
    "website-content-model-v1.2.0",
)


class ShadowUrlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inspection_id: str = Field(min_length=1, max_length=64)
    url: str = Field(min_length=1, max_length=2048)
    model_version: Literal["url-model-v1.0.0"] = "url-model-v1.0.0"

    @field_validator("url")
    @classmethod
    def check_http_scheme(cls, v: str) -> str:
        s = v.strip()
        if not (s.lower().startswith("http://") or s.lower().startswith("https://")):
            raise ValueError("url must use http:// or https:// scheme")
        return s


class ShadowWebsiteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inspection_id: str = Field(min_length=1, max_length=64)
    url: str = Field(min_length=1, max_length=2048)
    title: str = Field(default="", max_length=300)
    body_text: str = Field(default="", max_length=4000)
    has_password_input: bool = False
    has_otp_input: bool = False
    has_card_input: bool = False
    external_form_action: bool = False
    external_link_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    redirect_count: int = Field(default=0, ge=0, le=20)
    has_suspicious_download: bool = False
    has_upi_id: bool = False
    has_phone_number: bool = False
    is_https: bool = True
    include_url_model: bool = True
    model_versions: List[Literal["website-content-model-v1.1.0", "website-content-model-v1.2.0"]] = Field(
        default_factory=lambda: ["website-content-model-v1.1.0", "website-content-model-v1.2.0"]
    )

    @field_validator("url")
    @classmethod
    def check_http_scheme(cls, v: str) -> str:
        s = v.strip()
        if not (s.lower().startswith("http://") or s.lower().startswith("https://")):
            raise ValueError("url must use http:// or https:// scheme")
        return s


class ShadowModelPrediction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_version: str
    model_name: Optional[str] = None
    artifact_sha256: Optional[str] = None
    feature_contract_version: str = FEATURE_CONTRACT_VERSION
    status: Literal["executed", "unavailable", "error"]
    production_active: Literal[False] = False
    predicted_label: Optional[str] = None
    raw_probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    calibrated_probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    candidate_risk_score: Optional[int] = Field(default=None, ge=0, le=100)
    candidate_verdict: Optional[str] = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    error: Optional[str] = None


class ShadowInferenceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = OBSERVATION_SCHEMA_VERSION
    feature_contract_version: str = FEATURE_CONTRACT_VERSION
    inspection_id: str
    bridge_status: Literal["ok", "partial", "degraded"]
    predictions: Dict[str, ShadowModelPrediction]
