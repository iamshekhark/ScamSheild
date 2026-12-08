"""
Form Submission Destination & Data-Flow Analyzer (Phase 4).
Performs Public Suffix List (PSL)-aware registrable-domain comparison,
third-party form/payment provider recognition, lookalike detection,
and 7-state destination classification without active form submission.
"""

import re
from typing import Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from .models import (
    DestinationAnalysis,
    DestinationClassification,
    ExtractedForm,
)

# Comprehensive multi-part public suffixes (matches ml/datasets/prepare_datasets.py + common ccTLDs)
MULTI_PART_PUBLIC_SUFFIXES: Set[str] = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "co.in", "org.in", "gov.in", "net.in", "ac.in", "edu.in", "res.in", "bank.in", "nic.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "org.br", "gov.br",
    "co.nz", "org.nz", "govt.nz",
    "co.za", "org.za", "gov.za",
    "com.sg", "org.sg", "gov.sg",
    "com.cn", "org.cn", "gov.cn",
    "com.mx", "com.tw", "com.hk", "co.kr",
}

RISKY_TLDS: Set[str] = {
    "xyz", "top", "click", "buzz", "club", "tk", "ml", "ga", "cf", "gq",
    "icu", "cyou", "site", "online", "shop", "work", "live", "support", "cc", "rest", "surf",
}

KNOWN_THIRD_PARTY_PROVIDERS: Dict[str, Tuple[str, ...]] = {
    "Google Forms": ("docs.google.com", "forms.gle"),
    "Microsoft Forms": ("forms.office.com", "forms.microsoft.com"),
    "Typeform": ("typeform.com",),
    "Jotform": ("jotform.com", "jotform.us", "jotform.me"),
    "Formspree": ("formspree.io",),
    "Netlify Forms": ("netlify.app",),
    "Stripe": ("stripe.com", "checkout.stripe.com"),
    "Razorpay": ("razorpay.com", "api.razorpay.com", "rzp.io"),
    "PayPal": ("paypal.com", "checkout.paypal.com"),
    "Auth0": ("auth0.com",),
}

TRUSTED_BRAND_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "Google": ("google.com", "google.co.in", "gmail.com", "youtube.com", "gstatic.com"),
    "Microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"),
    "Apple": ("apple.com", "icloud.com"),
    "PayPal": ("paypal.com", "paypal.me"),
    "Amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"),
    "Paytm": ("paytm.com", "paytm.in", "paytmbank.com"),
    "SBI": ("onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"),
    "HDFC Bank": ("hdfcbank.com", "hdfcbank.net"),
    "ICICI Bank": ("icicibank.com",),
    "Axis Bank": ("axisbank.com",),
    "Razorpay": ("razorpay.com", "rzp.io"),
    "GitHub": ("github.com", "github.io"),
    "LinkedIn": ("linkedin.com", "licdn.com"),
}

HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s"})
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def get_registrable_domain(hostname: str) -> str:
    """Extract PSL-aware registrable domain (eTLD+1) from a hostname."""
    clean = (hostname or "").strip().lower().strip("[]").rstrip(".")
    if not clean:
        return ""
    if IPV4_RE.match(clean) or ":" in clean or clean == "localhost":
        return clean

    try:
        import tldextract  # type: ignore
        ext = tldextract.extract(clean)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
    except ImportError:
        pass

    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        prev = i
        for j, cb in enumerate(b, start=1):
            val = row[j - 1] if ca == cb else min(row[j - 1] + 1, prev + 1, row[j] + 1)
            row[j - 1] = prev
            prev = val
        row[len(b)] = prev
    return row[len(b)]


def _identify_third_party_provider(hostname: str) -> Optional[str]:
    clean = hostname.lower().rstrip(".")
    for provider, domains in KNOWN_THIRD_PARTY_PROVIDERS.items():
        if any(clean == d or clean.endswith("." + d) for d in domains):
            return provider
    return None


def _check_destination_suspicion(
    dest_host: str,
    dest_reg_domain: str,
    threat_intel_lookup: Optional[Callable[[str], Optional[str]]] = None,
) -> List[str]:
    signals: List[str] = []
    if IPV4_RE.match(dest_host) or ":" in dest_host:
        signals.append("Destination uses a raw IP address instead of a registered domain.")
    if any(part.startswith("xn--") for part in dest_host.split(".")):
        signals.append("Destination uses Punycode (xn--) internationalized domain encoding.")

    tld = dest_host.rsplit(".", 1)[-1] if "." in dest_host else ""
    if tld in RISKY_TLDS:
        signals.append(f"Destination uses high-abuse TLD '.{tld}'.")

    # Brand lookalike / subdomain deception check (strictly domain-boundary-aware)
    clean_reg = dest_reg_domain.split(".")[0] if dest_reg_domain else ""
    norm_reg = clean_reg.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    for brand, official_domains in TRUSTED_BRAND_DOMAINS.items():
        if any(dest_host == d or dest_host.endswith("." + d) for d in official_domains):
            break
        brand_token = brand.lower().replace(" ", "")
        # Subdomain deception: e.g. google.com.attacker.xyz
        if "." in dest_host and dest_reg_domain != dest_host:
            subdomain = dest_host[: -(len(dest_reg_domain) + 1)]
            if any(d in subdomain for d in official_domains) or (len(brand_token) >= 4 and brand_token in subdomain):
                signals.append(f"Destination subdomain mimics {brand} while hosted on '{dest_reg_domain}'.")
                break
        if len(brand_token) >= 4 and _edit_distance(norm_reg, brand_token) == 1 and norm_reg != brand_token:
            signals.append(f"Destination domain '{dest_reg_domain}' is a 1-char lookalike of {brand}.")
            break

    if threat_intel_lookup is not None:
        match = threat_intel_lookup(dest_reg_domain)
        if match:
            signals.append(f"Destination matched threat intelligence ({match}).")

    return signals


def analyze_form_destination(
    form: ExtractedForm,
    page_url: str,
    *,
    threat_intel_lookup: Optional[Callable[[str], Optional[str]]] = None,
) -> DestinationAnalysis:
    """Analyze where a single form submits its data and classify the domain relationship."""
    parsed_page = urlparse(page_url or "")
    page_host = (parsed_page.hostname or "").lower()
    page_reg = get_registrable_domain(page_host)

    if form.origin_relationship == "not_observable":
        return DestinationAnalysis(
            form_identifier=form.form_identifier,
            page_hostname=page_host,
            page_registrable_domain=page_reg,
            raw_action=form.raw_action,
            classification=DestinationClassification.NOT_OBSERVABLE,
            explanation="Form submission destination could not be observed statically (e.g., JS-handled submit).",
        )

    if form.origin_relationship == "invalid" or not form.action_url or not form.normalized_action_hostname:
        return DestinationAnalysis(
            form_identifier=form.form_identifier,
            page_hostname=page_host,
            page_registrable_domain=page_reg,
            raw_action=form.raw_action,
            normalized_action_url=form.action_url,
            classification=DestinationClassification.INVALID_DESTINATION,
            suspicious_indicators=["Invalid or non-HTTP(S) form action URL."],
            explanation="Form action is malformed or uses an executable/non-HTTP scheme.",
        )

    dest_host = form.normalized_action_hostname.lower()
    dest_reg = get_registrable_domain(dest_host)
    parsed_action = urlparse(form.action_url)
    is_https = parsed_action.scheme.lower() == "https"

    if form.origin_relationship == "same_origin":
        return DestinationAnalysis(
            form_identifier=form.form_identifier,
            page_hostname=page_host,
            page_registrable_domain=page_reg,
            raw_action=form.raw_action,
            normalized_action_url=form.action_url,
            destination_hostname=dest_host,
            destination_registrable_domain=dest_reg,
            classification=DestinationClassification.SAME_ORIGIN,
            is_https=is_https,
            explanation=f"Form submits to the same origin ({dest_host}).",
        )

    # Cross-origin: check same organization subdomain first
    if page_reg and dest_reg == page_reg:
        return DestinationAnalysis(
            form_identifier=form.form_identifier,
            page_hostname=page_host,
            page_registrable_domain=page_reg,
            raw_action=form.raw_action,
            normalized_action_url=form.action_url,
            destination_hostname=dest_host,
            destination_registrable_domain=dest_reg,
            classification=DestinationClassification.SAME_ORGANIZATION_SUBDOMAIN,
            is_https=is_https,
            explanation=f"Form submits to a sibling subdomain ({dest_host}) sharing registrable domain '{page_reg}'.",
        )

    # Check suspicious indicators on external destination
    suspicious = _check_destination_suspicion(dest_host, dest_reg, threat_intel_lookup=threat_intel_lookup)
    provider = _identify_third_party_provider(dest_host)

    if suspicious:
        return DestinationAnalysis(
            form_identifier=form.form_identifier,
            page_hostname=page_host,
            page_registrable_domain=page_reg,
            raw_action=form.raw_action,
            normalized_action_url=form.action_url,
            destination_hostname=dest_host,
            destination_registrable_domain=dest_reg,
            classification=DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION,
            third_party_provider=provider,
            is_https=is_https,
            suspicious_indicators=suspicious,
            explanation=f"Form submits to suspicious external destination '{dest_host}': {'; '.join(suspicious)}",
        )

    if provider:
        return DestinationAnalysis(
            form_identifier=form.form_identifier,
            page_hostname=page_host,
            page_registrable_domain=page_reg,
            raw_action=form.raw_action,
            normalized_action_url=form.action_url,
            destination_hostname=dest_host,
            destination_registrable_domain=dest_reg,
            classification=DestinationClassification.VERIFIED_THIRD_PARTY_PROVIDER,
            third_party_provider=provider,
            is_https=is_https,
            explanation=f"Form submits to recognized third-party provider '{provider}' ({dest_host}); content must still be evaluated.",
        )

    return DestinationAnalysis(
        form_identifier=form.form_identifier,
        page_hostname=page_host,
        page_registrable_domain=page_reg,
        raw_action=form.raw_action,
        normalized_action_url=form.action_url,
        destination_hostname=dest_host,
        destination_registrable_domain=dest_reg,
        classification=DestinationClassification.CROSS_ORIGIN_UNKNOWN,
        is_https=is_https,
        explanation=f"Form submits to an unverified external domain '{dest_host}' (registrable domain '{dest_reg}').",
    )


def analyze_all_form_destinations(
    forms: List[ExtractedForm],
    page_url: str,
    *,
    threat_intel_lookup: Optional[Callable[[str], Optional[str]]] = None,
) -> List[DestinationAnalysis]:
    return [
        analyze_form_destination(form, page_url, threat_intel_lookup=threat_intel_lookup)
        for form in forms
    ]
