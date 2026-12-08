"""
Page Context & Social Engineering Detection (Phase 8).
Analyzes visible page text and form context to distinguish normal auth/payment
flows from credential harvesting, OTP theft, and social-engineering coercion.
"""

import re
from typing import List, Set, Tuple

from bs4 import BeautifulSoup

from .models import (
    ClassifiedField,
    DestinationAnalysis,
    DestinationClassification,
    PageContextAnalysis,
    SensitiveFieldCategory,
    SocialEngineeringFinding,
)

SECURITY_EDUCATION_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|never|don't|should\s+not|beware\s+of|how\s+to\s+spot)\s+(?:share|disclose|give|send|enter|scams?)\b",
    re.IGNORECASE,
)

SOCIAL_ENGINEERING_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str, float, str], ...] = (
    (
        "ACCOUNT_SUSPENSION_WARNING",
        re.compile(r"\b(?:account\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|blocked|locked|deactivated|restricted))\b", re.IGNORECASE),
        "high",
        0.82,
        "Page claims the user's account is suspended, blocked, or about to be deactivated.",
    ),
    (
        "PASSWORD_EXPIRATION_NOTICE",
        re.compile(r"\b(?:password\s+(?:has\s+expired|expires\s+today|must\s+be\s+updated\s+immediately))\b", re.IGNORECASE),
        "medium",
        0.75,
        "Page pressures the user with an urgent password expiration notice.",
    ),
    (
        "FAKE_SECURITY_ALERT",
        re.compile(r"\b(?:critical\s+security\s+alert|device\s+(?:is\s+)?infected|zeus\s+trojan|virus\s+detected|unusual\s+sign-?in\s+blocked)\b", re.IGNORECASE),
        "high",
        0.85,
        "Page displays an alarming security or malware alert.",
    ),
    (
        "KYC_REACTIVATION_DEMAND",
        re.compile(r"\b(?:kyc\s+(?:update|verification|reactivat(?:e|ion)|pending|expired)|pan\s+card\s+update\s+mandatory)\b", re.IGNORECASE),
        "high",
        0.82,
        "Page demands urgent KYC or PAN reactivation.",
    ),
    (
        "DELIVERY_FEE_DEMAND",
        re.compile(r"\b(?:parcel|package|shipment|customs|courier)\b.{0,80}\b(?:delivery\s+fee|customs\s+duty|redelivery\s+charge|release\s+fee|pay\s+(?:rs\.?|inr|\$|₹)?\s*\d+)\b", re.IGNORECASE),
        "high",
        0.84,
        "Page claims a detained parcel/shipment requires a fee payment.",
    ),
    (
        "REFUND_VERIFICATION_PRETEXT",
        re.compile(r"\b(?:claim\s+your\s+refund|pending\s+refund|refund\s+verification|verify\s+(?:card|upi|bank)\s+to\s+receive)\b", re.IGNORECASE),
        "high",
        0.85,
        "Page uses a pending refund pretext to collect sensitive payment or OTP details.",
    ),
    (
        "PRIZE_REWARD_CLAIM",
        re.compile(r"\b(?:congratulations[,!]?\s+you\s+(?:have\s+)?won|claim\s+your\s+(?:prize|lottery|reward|cashback))\b", re.IGNORECASE),
        "high",
        0.80,
        "Page promotes an unsolicited prize or reward claim.",
    ),
    (
        "PAYMENT_FAILURE_NOTICE",
        re.compile(r"\b(?:payment\s+(?:failed|declined)|billing\s+problem|update\s+payment\s+method\s+immediately)\b", re.IGNORECASE),
        "medium",
        0.72,
        "Page claims a payment failure requiring immediate re-entry of details.",
    ),
    (
        "URGENCY_COERCION",
        re.compile(r"\b(?:within\s+24\s+hours|act\s+now|final\s+notice|immediate\s+action\s+required|urgent\s+verification)\b", re.IGNORECASE),
        "medium",
        0.65,
        "Page uses artificial time pressure to rush user action.",
    ),
    (
        "REMOTE_ACCESS_REQUEST",
        re.compile(r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|screenconnect)\b", re.IGNORECASE),
        "high",
        0.85,
        "Page references remote-access software commonly abused in tech-support scams.",
    ),
    (
        "FAKE_SUPPORT_NUMBER",
        re.compile(r"\b(?:call\s+(?:helpline|toll[-\s]?free|support\s+now)|certified\s+tech\s+support\s+(?:number|helpline))\b", re.IGNORECASE),
        "medium",
        0.72,
        "Page urges calling an unverified support/helpline number.",
    ),
)


def extract_visible_text_and_title(html: str) -> Tuple[str, str]:
    """Extract clean page title and visible body text using BeautifulSoup."""
    if not html or not html.strip():
        return "", ""
    soup = BeautifulSoup(html, "html.parser")
    title = ""
    if soup.title and soup.title.string:
        title = " ".join(soup.title.string.split()).strip()[:200]
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    body_text = " ".join(soup.get_text(" ", strip=True).split()).strip()
    return title, body_text[:6000]


def analyze_page_context(
    html: str,
    classified_fields: List[ClassifiedField],
    destinations: List[DestinationAnalysis],
) -> PageContextAnalysis:
    """Analyze visible page text and form context for social-engineering and intent."""
    title, visible_text = extract_visible_text_and_title(html)
    full_text = f"{title} {visible_text}".strip()
    negation_triggered = bool(SECURITY_EDUCATION_NEGATION_RE.search(full_text))

    findings: List[SocialEngineeringFinding] = []
    if full_text and not negation_triggered:
        for pattern_type, regex, severity, confidence, explanation in SOCIAL_ENGINEERING_PATTERNS:
            m = regex.search(full_text)
            if m:
                findings.append(
                    SocialEngineeringFinding(
                        pattern_type=pattern_type,
                        severity=severity,  # type: ignore[arg-type]
                        confidence=confidence,
                        matched_phrase=m.group(0)[:120],
                        explanation=explanation,
                    )
                )

    categories: Set[SensitiveFieldCategory] = {f.category for f in classified_fields}
    has_password = SensitiveFieldCategory.PASSWORD in categories
    has_otp = SensitiveFieldCategory.OTP in categories
    has_payment = bool(
        categories & {SensitiveFieldCategory.PAYMENT_CARD, SensitiveFieldCategory.BANKING, SensitiveFieldCategory.UPI}
    )
    has_external_suspicious = any(
        d.classification in (
            DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION,
            DestinationClassification.CROSS_ORIGIN_UNKNOWN,
        )
        for d in destinations
    )
    has_high_se = any(f.severity in ("high", "critical") for f in findings)

    if has_otp and (has_external_suspicious or has_high_se or has_password):
        intent = "otp_harvesting"
    elif has_payment and (has_external_suspicious or has_high_se):
        intent = "fake_payment_verification"
    elif has_password and (has_external_suspicious or has_high_se):
        intent = "suspicious_credential_collection"
    elif has_high_se:
        intent = "social_engineering_coercion"
    elif has_payment:
        intent = "routine_payment"
    elif has_password and SensitiveFieldCategory.EMAIL in categories and len(classified_fields) >= 3:
        intent = "legitimate_registration"
    elif has_password:
        intent = "normal_authentication"
    else:
        intent = "informational"

    return PageContextAnalysis(
        title=title,
        visible_text_length=len(visible_text),
        page_intent=intent,  # type: ignore[arg-type]
        social_engineering_findings=findings,
        negation_guard_triggered=negation_triggered,
    )
