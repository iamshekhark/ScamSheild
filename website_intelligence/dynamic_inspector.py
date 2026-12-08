"""
Controlled Playwright Dynamic Content Inspector (Phase 5).
Runs an isolated, read-only browser context with:
- Downloads disabled
- Permissions denied
- Every outbound request validated against ScamShield SSRF policy
- Strict navigation timeout and request-count limits
- Zero form submissions, zero credential entry, zero CAPTCHA/auth bypass
- Graceful fallback to static inspection when Playwright is unavailable
"""

import time
from typing import Callable, List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from .fetcher import SSRFBlockedError, UnsupportedTargetError, validate_target_url


class DynamicInspectionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attempted: bool = False
    dynamic_content_inspected: bool = False
    rendered_html: Optional[str] = None
    final_url: Optional[str] = None
    blocked_requests: List[str] = Field(default_factory=list)
    status_reason: str = ""
    latency_ms: float = 0.0


def is_playwright_available() -> bool:
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except ImportError:
        return False


def validate_browser_request_url(
    raw_url: str,
    *,
    dns_resolver: Optional[Callable[[str, int], List[str]]] = None,
) -> bool:
    """Return True only if an outbound browser request passes SSRF & scheme policy."""
    scheme = (urlparse(raw_url or "").scheme or "").lower()
    if scheme in ("about", "data", "blob"):
        # Allow inert about:blank or inline data/blob subresources, block file://, ftp://, ws://
        return scheme == "about"
    try:
        if dns_resolver is not None:
            validate_target_url(raw_url, resolver=dns_resolver)
        else:
            validate_target_url(raw_url)
        return True
    except (SSRFBlockedError, UnsupportedTargetError, Exception):
        return False


def inspect_dynamic_page(
    target_url: str,
    *,
    timeout_ms: int = 8000,
    max_requests: int = 40,
    dns_resolver: Optional[Callable[[str, int], List[str]]] = None,
) -> DynamicInspectionResult:
    """
    Safely render target_url in an isolated Playwright Chromium context.
    Falls back cleanly if Playwright is not installed or if target fails SSRF policy.
    """
    t0 = time.perf_counter()

    # Pre-validate initial URL before launching browser
    if not validate_browser_request_url(target_url, dns_resolver=dns_resolver):
        return DynamicInspectionResult(
            attempted=True,
            dynamic_content_inspected=False,
            status_reason="Target URL blocked by SSRF/scheme policy prior to dynamic browser launch.",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    if not is_playwright_available():
        return DynamicInspectionResult(
            attempted=False,
            dynamic_content_inspected=False,
            status_reason="Playwright browser runtime is not installed; fell back to static HTML inspection.",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    from playwright.sync_api import sync_playwright  # type: ignore

    blocked_requests: List[str] = []
    request_count = 0

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-extensions",
                    "--disable-background-networking",
                ],
            )
            context = browser.new_context(
                accept_downloads=False,
                java_script_enabled=True,
                ignore_https_errors=False,
                permissions=[],
            )
            page = context.new_page()
            page.set_default_timeout(timeout_ms)

            def _route_handler(route) -> None:  # type: ignore[no-untyped-def]
                nonlocal request_count
                req_url = route.request.url
                request_count += 1
                if request_count > max_requests:
                    blocked_requests.append(f"max_requests_exceeded:{req_url[:100]}")
                    route.abort()
                    return
                if not validate_browser_request_url(req_url, dns_resolver=dns_resolver):
                    blocked_requests.append(f"ssrf_blocked:{req_url[:100]}")
                    route.abort()
                    return
                route.continue_()

            page.route("**/*", _route_handler)
            page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
            # Brief settle for client-side SPA hydration without executing form submits
            page.wait_for_timeout(1200)
            rendered_html = page.content()
            final_url = page.url
            context.close()
            browser.close()

        return DynamicInspectionResult(
            attempted=True,
            dynamic_content_inspected=True,
            rendered_html=rendered_html[:512 * 1024],
            final_url=final_url,
            blocked_requests=blocked_requests,
            status_reason="Dynamic DOM rendered in isolated browser context (read-only, downloads disabled).",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
    except Exception as exc:
        return DynamicInspectionResult(
            attempted=True,
            dynamic_content_inspected=False,
            blocked_requests=blocked_requests,
            status_reason=f"Dynamic browser inspection failed ({type(exc).__name__}); fell back to static HTML.",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
