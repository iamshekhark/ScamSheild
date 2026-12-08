"""
Iframe & Embedded Form Intelligence (Phase 6).
Inspects <iframe> metadata, recognizes third-party form providers
(Google Forms, Microsoft Forms, Typeform, Jotform), respects cross-origin
boundaries (reporting CROSS_ORIGIN_CONTENT_NOT_INSPECTED), and never
invents iframe fields.
"""

from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from pydantic import BaseModel, ConfigDict, Field

from .destination_analyzer import get_registrable_domain

EMBEDDED_FORM_PROVIDERS: Dict[str, tuple[str, ...]] = {
    "Google Forms": ("docs.google.com", "forms.gle"),
    "Microsoft Forms": ("forms.office.com", "forms.microsoft.com"),
    "Typeform": ("typeform.com",),
    "Jotform": ("jotform.com", "jotform.us", "jotform.me"),
    "Stripe Checkout": ("checkout.stripe.com", "js.stripe.com"),
    "Razorpay": ("checkout.razorpay.com", "api.razorpay.com"),
}


class IframeMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    iframe_index: int
    raw_src: Optional[str] = None
    src_url: Optional[str] = None
    hostname: Optional[str] = None
    registrable_domain: Optional[str] = None
    title: Optional[str] = None
    name: Optional[str] = None
    sandbox: List[str] = Field(default_factory=list)
    loading: Optional[str] = None
    is_same_origin: bool = False
    provider: Optional[str] = None
    inspection_status: str = "CROSS_ORIGIN_CONTENT_NOT_INSPECTED"
    notes: str = ""


def _identify_iframe_provider(hostname: str) -> Optional[str]:
    clean = (hostname or "").lower().rstrip(".")
    for provider, domains in EMBEDDED_FORM_PROVIDERS.items():
        if any(clean == d or clean.endswith("." + d) for d in domains):
            return provider
    return None


def analyze_iframes(html: str, page_url: str) -> List[IframeMetadata]:
    """Extract all <iframe> tags and classify origin, provider, and inspection status."""
    if not html or not html.strip():
        return []

    soup = BeautifulSoup(html, "html.parser")
    parsed_page = urlparse(page_url or "")
    page_host = (parsed_page.hostname or "").lower()
    page_scheme = parsed_page.scheme.lower()
    page_port = parsed_page.port or (443 if page_scheme == "https" else 80)

    results: List[IframeMetadata] = []
    for idx, tag in enumerate(soup.find_all("iframe")):
        raw_src = tag.get("src")
        raw_src_str = str(raw_src).strip() if raw_src is not None else None
        title = " ".join(str(tag.get("title") or "").split()).strip()[:160] or None
        name = " ".join(str(tag.get("name") or "").split()).strip()[:120] or None
        loading = str(tag.get("loading") or "").strip().lower() or None

        sandbox_attr = tag.get("sandbox")
        if isinstance(sandbox_attr, list):
            sandbox = [str(s).strip() for s in sandbox_attr if str(s).strip()]
        elif isinstance(sandbox_attr, str):
            sandbox = [s.strip() for s in sandbox_attr.split() if s.strip()]
        else:
            sandbox = []

        if not raw_src_str or raw_src_str.lower().startswith(("about:blank", "javascript:", "data:")):
            results.append(
                IframeMetadata(
                    iframe_index=idx,
                    raw_src=raw_src_str,
                    title=title,
                    name=name,
                    sandbox=sandbox,
                    loading=loading,
                    is_same_origin=False,
                    inspection_status="INLINE_OR_UNOBSERVABLE_SRC",
                    notes="Iframe uses blank, inline, or non-HTTP(S) source.",
                )
            )
            continue

        resolved = urljoin(page_url, raw_src_str)
        parsed_src = urlparse(resolved)
        src_host = (parsed_src.hostname or "").lower() or None
        src_reg = get_registrable_domain(src_host) if src_host else None
        src_scheme = parsed_src.scheme.lower()
        src_port = parsed_src.port or (443 if src_scheme == "https" else 80)

        same_origin = bool(
            src_host
            and src_scheme == page_scheme
            and src_host == page_host
            and src_port == page_port
        )
        provider = _identify_iframe_provider(src_host or "")
        status = "SAME_ORIGIN_EMBEDDED" if same_origin else "CROSS_ORIGIN_CONTENT_NOT_INSPECTED"
        notes = (
            f"Same-origin iframe hosted on {src_host}."
            if same_origin
            else (
                f"Cross-origin iframe hosted on {src_host or 'unknown'}"
                + (f" ({provider})" if provider else "")
                + "; inner DOM not inspected due to cross-origin isolation."
            )
        )

        results.append(
            IframeMetadata(
                iframe_index=idx,
                raw_src=raw_src_str,
                src_url=resolved,
                hostname=src_host,
                registrable_domain=src_reg,
                title=title,
                name=name,
                sandbox=sandbox,
                loading=loading,
                is_same_origin=same_origin,
                provider=provider,
                inspection_status=status,
                notes=notes,
            )
        )

    return results
