"""
ScamShield Website Intelligence Package.
Provides SSRF-hardened website fetching, comprehensive HTML form extraction,
contextual sensitive-field classification, PSL-aware destination analysis,
and explainable phishing evidence generation.
"""

from .models import (
    CompletenessInfo,
    ExtractedForm,
    FetchResult,
    FormButtonMetadata,
    FormExtractionResult,
    FormFieldsetInfo,
    FormInputMetadata,
    FormSelectOption,
    InspectionCompletenessStatus,
    RedirectHop,
)

__all__ = [
    "CompletenessInfo",
    "ExtractedForm",
    "FetchResult",
    "FormButtonMetadata",
    "FormExtractionResult",
    "FormFieldsetInfo",
    "FormInputMetadata",
    "FormSelectOption",
    "InspectionCompletenessStatus",
    "RedirectHop",
]
