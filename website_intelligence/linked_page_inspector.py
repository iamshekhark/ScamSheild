"""
Controlled Same-Site Linked-Page Discovery & Inspection (Phase 16).
Optional and disabled by default (include_linked_pages=False).
Strictly same-site, allowlisted path keywords only, bounded depth/page count,
no button clicks, no form submissions, and full SSRF revalidation per page.
"""

import re
from typing import List, Set
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from pydantic import BaseModel, ConfigDict, Field

from .destination_analyzer import get_registrable_domain
from .evidence_engine import inspect_website_static
from .fetcher import SafeWebsiteFetcher
from .models import WebsiteIntelligenceReport

ALLOWED_LINK_KEYWORDS_RE = re.compile(
    r"(?:login|signin|sign-in|register|signup|sign-up|verify|verification|payment|checkout|kyc|contact)",
    re.IGNORECASE,
)


class LinkedPageResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    link_text: str = ""
    depth: int = 1
    verdict: str
    risk_score: int | None = None
    form_count: int = 0
    completeness: str


class LinkedPagesInspectionSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    max_pages: int = 3
    max_depth: int = 1
    pages_inspected: List[LinkedPageResult] = Field(default_factory=list)
    provenance_notice: str = (
        "Additional same-site pages inspected via static link discovery only (no clicks or form submissions)."
    )


def discover_allowed_same_site_links(
    html: str,
    base_url: str,
    *,
    max_pages: int = 3,
) -> List[tuple[str, str]]:
    """Discover up to max_pages same-site links matching allowed auth/kyc/payment/contact keywords."""
    if not html or not html.strip():
        return []
    soup = BeautifulSoup(html, "html.parser")
    base_host = (urlparse(base_url).hostname or "").lower()
    base_reg = get_registrable_domain(base_host)

    candidates: List[tuple[str, str]] = []
    seen: Set[str] = {base_url.rstrip("/")}

    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        resolved = urljoin(base_url, href)
        parsed = urlparse(resolved)
        if parsed.scheme.lower() not in ("http", "https"):
            continue
        link_host = (parsed.hostname or "").lower()
        if get_registrable_domain(link_host) != base_reg:
            continue

        normalized = resolved.split("#", 1)[0].rstrip("/")
        if normalized in seen:
            continue

        link_text = " ".join(a.get_text(" ", strip=True).split())[:80]
        if ALLOWED_LINK_KEYWORDS_RE.search(parsed.path) or ALLOWED_LINK_KEYWORDS_RE.search(link_text):
            seen.add(normalized)
            candidates.append((resolved.split("#", 1)[0], link_text))
            if len(candidates) >= max_pages:
                break

    return candidates


def inspect_linked_same_site_pages(
    html: str,
    base_url: str,
    *,
    fetcher: SafeWebsiteFetcher | None = None,
    max_pages: int = 3,
) -> LinkedPagesInspectionSummary:
    """Safely inspect discovered same-site links with full SSRF revalidation."""
    active_fetcher = fetcher or SafeWebsiteFetcher()
    links = discover_allowed_same_site_links(html, base_url, max_pages=max_pages)
    results: List[LinkedPageResult] = []

    for link_url, link_text in links:
        rep: WebsiteIntelligenceReport = inspect_website_static(link_url, fetcher=active_fetcher)
        results.append(
            LinkedPageResult(
                url=link_url,
                link_text=link_text,
                depth=1,
                verdict=rep.risk.verdict,
                risk_score=rep.risk.score,
                form_count=len(rep.forms),
                completeness=rep.inspection.inspection_completeness.value,
            )
        )

    return LinkedPagesInspectionSummary(
        enabled=True,
        max_pages=max_pages,
        max_depth=1,
        pages_inspected=results,
    )
