"""
Contextual Sensitive Information Field Classifier (Phase 3).
Classifies form inputs into 13 deterministic categories with confidence and
evidence explanations, avoiding single-keyword false positives.
"""

import re
from typing import Dict, List, Optional, Tuple

from .models import (
    ClassifiedField,
    ExtractedForm,
    FormInputMetadata,
    SensitiveFieldCategory,
)

NON_DATA_TYPES = {"hidden", "submit", "button", "reset", "image"}

# Generic "code" exclusions so promo_code / postal_code / country_code never trigger OTP
NON_OTP_CODE_RE = re.compile(
    r"\b(?:promo|coupon|discount|referral|postal|zip|pin\s*code|area|country|currency|language|voucher|gift|hs|ifsc|swift|bic|qr)\b",
    re.IGNORECASE,
)

OTP_STRONG_RE = re.compile(
    r"\b(?:otp|one[-\s]?time\s*(?:password|passcode|code)|2fa|mfa|totp|authenticator\s*code|sms\s*code|email\s*verification\s*code)\b",
    re.IGNORECASE,
)
OTP_CONTEXT_RE = re.compile(
    r"\b(?:otp|one[-\s]?time|2fa|mfa|sms|authenticator|verify\s+(?:your\s+)?(?:account|login|identity|phone|email)|enter\s+(?:the\s+)?\d[-\s]?digit)\b",
    re.IGNORECASE,
)
VERIFICATION_CODE_RE = re.compile(r"\b(?:verification[_\s-]?code|auth[_\s-]?code|security[_\s-]?code|passcode)\b", re.IGNORECASE)

PASSWORD_RE = re.compile(r"\b(?:password|passwd|pwd|passphrase|login[_\s-]?pin|atm[_\s-]?pin|mpin|tpin)\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b(?:e-?mail|gmail|email[_\s-]?address|mail[_\s-]?id)\b", re.IGNORECASE)
PHONE_RE = re.compile(r"\b(?:phone|mobile|telephone|cell|contact[_\s-]?number|whatsapp[_\s-]?(?:no|number)|tel)\b", re.IGNORECASE)
PAYMENT_CARD_RE = re.compile(
    r"\b(?:card[_\s-]?number|cc[_\s-]?num|cvv|cvc|cid|card[_\s-]?expiry|expir(?:y|ation)[_\s-]?(?:date|month|year)|debit[_\s-]?card|credit[_\s-]?card|name[_\s-]?on[_\s-]?card)\b",
    re.IGNORECASE,
)
BANKING_RE = re.compile(
    r"\b(?:bank[_\s-]?account|account[_\s-]?number|acct[_\s-]?no|ifsc|iban|routing[_\s-]?number|swift[_\s-]?code|netbanking|cif[_\s-]?number|branch[_\s-]?code)\b",
    re.IGNORECASE,
)
UPI_RE = re.compile(r"\b(?:upi[_\s-]?(?:id|vpa|handle|address)|vpa|virtual[_\s-]?payment[_\s-]?address)\b", re.IGNORECASE)
GOV_ID_RE = re.compile(
    r"\b(?:pan[_\s-]?(?:card|number)|aadhaar|aadhar|passport[_\s-]?(?:no|number)|ssn|social[_\s-]?security|driving[_\s-]?licen[cs]e|voter[_\s-]?id|national[_\s-]?id|tax[_\s-]?id)\b",
    re.IGNORECASE,
)
ADDRESS_RE = re.compile(
    r"\b(?:street[_\s-]?address|residential[_\s-]?address|billing[_\s-]?address|shipping[_\s-]?address|city|state|province|postal[_\s-]?code|zip[_\s-]?code|country)\b",
    re.IGNORECASE,
)
PERSONAL_INFO_RE = re.compile(
    r"\b(?:date[_\s-]?of[_\s-]?birth|dob|birth[_\s-]?date|gender|marital[_\s-]?status|nationality|occupation|income)\b",
    re.IGNORECASE,
)
IDENTITY_RE = re.compile(
    r"\b(?:full[_\s-]?name|first[_\s-]?name|last[_\s-]?name|given[_\s-]?name|family[_\s-]?name|username|user[_\s-]?id|display[_\s-]?name|your[_\s-]?name)\b",
    re.IGNORECASE,
)

SENSITIVITY_MAP: Dict[SensitiveFieldCategory, str] = {
    SensitiveFieldCategory.PASSWORD: "high",
    SensitiveFieldCategory.OTP: "high",
    SensitiveFieldCategory.PAYMENT_CARD: "high",
    SensitiveFieldCategory.BANKING: "high",
    SensitiveFieldCategory.UPI: "high",
    SensitiveFieldCategory.GOVERNMENT_ID: "high",
    SensitiveFieldCategory.FILE_UPLOAD: "medium",
    SensitiveFieldCategory.PHONE: "medium",
    SensitiveFieldCategory.ADDRESS: "medium",
    SensitiveFieldCategory.PERSONAL_INFORMATION: "medium",
    SensitiveFieldCategory.EMAIL: "low",
    SensitiveFieldCategory.IDENTITY: "low",
    SensitiveFieldCategory.UNKNOWN: "none",
}


def _collect_field_signals(field: FormInputMetadata) -> Tuple[str, List[str]]:
    parts: List[str] = []
    sources: List[str] = []
    for attr_name, val in (
        ("name", field.name),
        ("id", field.input_id),
        ("placeholder", field.placeholder),
        ("label", field.associated_label),
        ("aria-label", field.aria_label),
        ("aria-description", field.aria_description),
        ("legend", field.fieldset_legend),
        ("autocomplete", field.autocomplete),
    ):
        if val:
            parts.append(val)
            sources.append(f"{attr_name}='{val[:60]}'")
    return " ".join(parts), sources


def classify_field(
    field: FormInputMetadata,
    *,
    form_identifier: str = "orphan",
    form_context_text: str = "",
) -> ClassifiedField:
    """Classify a single form control using its attributes and surrounding form context."""
    itype = (field.input_type or "text").lower()
    label_desc = field.associated_label or field.aria_label or field.placeholder or field.name or field.input_id

    if itype in NON_DATA_TYPES:
        return ClassifiedField(
            form_identifier=form_identifier,
            field_index=field.field_index,
            field_name=field.name,
            field_id=field.input_id,
            input_type=itype,
            label_or_description=label_desc,
            category=SensitiveFieldCategory.UNKNOWN,
            sensitivity_level="none",
            confidence=0.95,
            evidence=[f"input_type='{itype}' (non-user-input control)"],
            explanation=f"Control of type '{itype}' does not directly collect sensitive user input.",
        )

    signal_text, attr_evidence = _collect_field_signals(field)
    combined_context = f"{signal_text} {form_context_text}".strip()
    ac = (field.autocomplete or "").lower()

    def _result(cat: SensitiveFieldCategory, conf: float, ev: List[str], exp: str) -> ClassifiedField:
        return ClassifiedField(
            form_identifier=form_identifier,
            field_index=field.field_index,
            field_name=field.name,
            field_id=field.input_id,
            input_type=itype,
            label_or_description=label_desc,
            category=cat,
            sensitivity_level=SENSITIVITY_MAP[cat],  # type: ignore[arg-type]
            confidence=round(conf, 2),
            evidence=ev,
            explanation=exp,
        )

    # 1. Explicit HTML5 input types & autocomplete attributes
    if itype == "password" or ac in ("current-password", "new-password"):
        ev = [f"type='{itype}'"] + ([f"autocomplete='{ac}'"] if ac else []) + attr_evidence[:2]
        return _result(
            SensitiveFieldCategory.PASSWORD,
            0.98,
            ev,
            "Field explicitly requests a password via HTML input type or autocomplete attribute.",
        )

    if itype == "file":
        return _result(
            SensitiveFieldCategory.FILE_UPLOAD,
            0.95,
            ["type='file'"] + attr_evidence[:2],
            "Field allows uploading files or documents.",
        )

    if ac == "one-time-code" or OTP_STRONG_RE.search(signal_text):
        ev = ([f"autocomplete='{ac}'"] if ac == "one-time-code" else []) + attr_evidence[:3]
        return _result(
            SensitiveFieldCategory.OTP,
            0.92,
            ev or ["OTP keyword in field metadata"],
            "Field requests a one-time password or 2FA verification code.",
        )

    # Contextual verification_code: require supporting OTP/auth context & exclude promo/postal codes
    if VERIFICATION_CODE_RE.search(signal_text) and not NON_OTP_CODE_RE.search(signal_text):
        if OTP_CONTEXT_RE.search(combined_context):
            return _result(
                SensitiveFieldCategory.OTP,
                0.85,
                attr_evidence[:3] + ["supporting OTP/verification context in form"],
                "Verification code field appears alongside OTP or authentication verification context.",
            )

    # 2. Financial / Payment / Banking / UPI / Government ID
    if GOV_ID_RE.search(signal_text):
        return _result(
            SensitiveFieldCategory.GOVERNMENT_ID,
            0.90,
            attr_evidence[:3],
            "Field requests government-issued identity details (e.g., PAN, Aadhaar, passport, SSN).",
        )

    if ac.startswith("cc-") or PAYMENT_CARD_RE.search(signal_text):
        return _result(
            SensitiveFieldCategory.PAYMENT_CARD,
            0.92,
            ([f"autocomplete='{ac}'"] if ac.startswith("cc-") else []) + attr_evidence[:3],
            "Field requests payment card details (card number, expiry, or CVV/CVC).",
        )

    if UPI_RE.search(signal_text):
        return _result(
            SensitiveFieldCategory.UPI,
            0.90,
            attr_evidence[:3],
            "Field requests a UPI ID / Virtual Payment Address.",
        )

    if BANKING_RE.search(signal_text):
        return _result(
            SensitiveFieldCategory.BANKING,
            0.90,
            attr_evidence[:3],
            "Field requests banking account or routing/IFSC information.",
        )

    # 3. Password by label/name when type=text
    if PASSWORD_RE.search(signal_text):
        return _result(
            SensitiveFieldCategory.PASSWORD,
            0.84,
            attr_evidence[:3],
            "Text field metadata indicates it requests a password or PIN.",
        )

    # 4. Contact & Identity fields
    if itype == "email" or ac == "email" or EMAIL_RE.search(signal_text):
        ev = ([f"type='{itype}'"] if itype == "email" else []) + attr_evidence[:3]
        return _result(
            SensitiveFieldCategory.EMAIL,
            0.94 if (itype == "email" or ac == "email") else 0.85,
            ev,
            "Field requests an email address.",
        )

    if itype == "tel" or ac.startswith("tel") or PHONE_RE.search(signal_text):
        ev = ([f"type='{itype}'"] if itype == "tel" else []) + attr_evidence[:3]
        return _result(
            SensitiveFieldCategory.PHONE,
            0.92 if (itype == "tel" or ac.startswith("tel")) else 0.82,
            ev,
            "Field requests a phone or mobile number.",
        )

    if ADDRESS_RE.search(signal_text) or ac in ("street-address", "postal-code", "country", "address-line1"):
        return _result(
            SensitiveFieldCategory.ADDRESS,
            0.82,
            attr_evidence[:3],
            "Field requests postal or residential address information.",
        )

    if PERSONAL_INFO_RE.search(signal_text) or ac in ("bday", "sex"):
        return _result(
            SensitiveFieldCategory.PERSONAL_INFORMATION,
            0.80,
            attr_evidence[:3],
            "Field requests personal demographic information (e.g., date of birth).",
        )

    if IDENTITY_RE.search(signal_text) or ac in ("name", "given-name", "family-name", "username"):
        return _result(
            SensitiveFieldCategory.IDENTITY,
            0.82,
            attr_evidence[:3],
            "Field requests user name or account identifier.",
        )

    return _result(
        SensitiveFieldCategory.UNKNOWN,
        0.50,
        attr_evidence[:2] or [f"type='{itype}'"],
        "Field purpose could not be deterministically mapped to a sensitive category.",
    )


def classify_form_fields(
    forms: List[ExtractedForm],
    orphan_inputs: Optional[List[FormInputMetadata]] = None,
    page_context_text: str = "",
) -> List[ClassifiedField]:
    """Classify all inputs across extracted forms and optional orphan inputs."""
    results: List[ClassifiedField] = []
    for form in forms:
        fieldset_ctx = " ".join(fs.legend for fs in form.fieldsets if fs.legend)
        button_ctx = " ".join(b.text for b in form.buttons if b.text)
        form_ctx = f"{form.form_name or ''} {form.form_id or ''} {fieldset_ctx} {button_ctx} {page_context_text}".strip()
        for field in form.inputs:
            results.append(
                classify_field(
                    field,
                    form_identifier=form.form_identifier,
                    form_context_text=form_ctx,
                )
            )

    for orphan in orphan_inputs or []:
        results.append(
            classify_field(
                orphan,
                form_identifier="orphan_inputs",
                form_context_text=page_context_text,
            )
        )
    return results
