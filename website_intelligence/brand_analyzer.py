"""
Brand & Domain Impersonation Analyzer (Phase 9).
Keeps brand_mentioned, brand_visually_imitated, domain_impersonation_suspected,
domain_ownership_verified, and credential_submission_destination_suspicious
strictly separate and domain-boundary-aware.
"""

import re
from typing import List, Optional
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .destination_analyzer import (
    TRUSTED_BRAND_DOMAINS,
    get_registrable_domain,
)
from .models import (
    BrandImpersonationAnalysis,
    ClassifiedField,
    DestinationAnalysis,
    DestinationClassification,
    SensitiveFieldCategory,
)


def _is_official_brand_host(hostname: str, brand_domains: tuple[str, ...]) -> bool:
    clean = (hostname or "").lower().rstrip(".")
    if not clean:
        return False
    return any(clean == d or clean.endswith("." + d) for d in brand_domains)


def analyze_brand_impersonation(
    *,
    html: str,
    page_url: str,
    title: str,
    visible_text: str,
    classified_fields: List[ClassifiedField],
    destinations: List[DestinationAnalysis],
) -> BrandImpersonationAnalysis:
    """Evaluate brand references vs. verified domain ownership and form destinations."""
    parsed = urlparse(page_url or "")
    host = (parsed.hostname or "").lower()
    reg_domain = get_registrable_domain(host)

    # 1. Check domain ownership against TRUSTED_BRAND_DOMAINS (domain-boundary-aware)
    verified_brand: Optional[str] = None
    for brand, domains in TRUSTED_BRAND_DOMAINS.items():
        if _is_official_brand_host(host, domains):
            verified_brand = brand
            break

    # 2. Extract visual/heading/logo cues + title/body mentions
    visual_text_parts: List[str] = [title]
    if html and html.strip():
        soup = BeautifulSoup(html, "html.parser")
        for img in soup.find_all("img", alt=True)[:20]:
            visual_text_parts.append(str(img.get("alt") or ""))
        for h in soup.find_all(["h1", "h2"])[:5]:
            visual_text_parts.append(h.get_text(" ", strip=True))
    visual_blob = " ".join(visual_text_parts).lower()
    full_blob = f"{title} {visible_text[:2500]}".lower()

    brands_mentioned: List[str] = []
    brand_visually_imitated: Optional[str] = None
    for brand in TRUSTED_BRAND_DOMAINS:
        token = brand.lower()
        if re.search(rf"\b{re.escape(token)}\b", full_blob):
            brands_mentioned.append(brand)
            if brand != verified_brand and re.search(rf"\b{re.escape(token)}\b", visual_blob):
                if brand_visually_imitated is None:
                    brand_visually_imitated = brand

    # 3. Check sensitive credential/payment forms & destination suspicion
    sensitive_cats = {
        SensitiveFieldCategory.PASSWORD,
        SensitiveFieldCategory.OTP,
        SensitiveFieldCategory.PAYMENT_CARD,
        SensitiveFieldCategory.BANKING,
        SensitiveFieldCategory.UPI,
    }
    has_sensitive_fields = any(f.category in sensitive_cats for f in classified_fields)
    suspicious_dest = any(
        d.classification in (
            DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION,
            DestinationClassification.CROSS_ORIGIN_UNKNOWN,
            DestinationClassification.INVALID_DESTINATION,
        )
        for d in destinations
    )
    credential_dest_suspicious = bool(has_sensitive_fields and suspicious_dest)

    # 4. Domain impersonation suspected when unverified page visually imitates a brand
    #    with login/verification/sensitive fields OR submits credentials externally
    domain_impersonation_suspected = bool(
        verified_brand is None
        and brand_visually_imitated is not None
        and (has_sensitive_fields or re.search(r"\b(?:sign\s*in|log\s*in|verify|account|kyc|security)\b", visual_blob))
    )

    if verified_brand:
        explanation = f"Hostname '{host}' is verified as an official {verified_brand} domain ({reg_domain})."
    elif domain_impersonation_suspected:
        explanation = (
            f"Page visually references '{brand_visually_imitated}' in title/headings/logos, "
            f"but is hosted on unverified domain '{reg_domain}'."
        )
    elif brands_mentioned:
        explanation = f"Page mentions {', '.join(brands_mentioned)} without confirmed domain ownership."
    else:
        explanation = "No known brand impersonation signals observed."

    return BrandImpersonationAnalysis(
        brands_mentioned=brands_mentioned,
        brand_visually_imitated=brand_visually_imitated,
        domain_impersonation_suspected=domain_impersonation_suspected,
        domain_ownership_verified=verified_brand is not None,
        verified_brand=verified_brand,
        credential_submission_destination_suspicious=credential_dest_suspicious,
        explanation=explanation,
    )
