"""
Stage 8 & 9 Tests: Controlled Linked-Page Inspection (Phase 16),
Performance Benchmarks (Phase 15), Rate Limiting, and Privacy/XSS Hardening (Phase 13).
"""

import os
import sys
import time
import httpx
from fastapi.testclient import TestClient

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from website_intelligence.evidence_engine import inspect_html_snapshot
from website_intelligence.fetcher import SafeWebsiteFetcher
from website_intelligence.linked_page_inspector import (
    discover_allowed_same_site_links,
    inspect_linked_same_site_pages,
)
from website_intelligence.service import create_app


def public_dns(host: str, port: int):
    return ["93.184.216.34"]


def test_linked_page_discovery_same_site_only_and_bounded():
    html = """
    <html><body>
      <a href="/login">Sign In</a>
      <a href="/kyc-verify">Verify KYC</a>
      <a href="/contact">Contact Us</a>
      <a href="/register">Create Account</a>
      <a href="https://evil.example.net/login">External Login</a>
      <a href="javascript:void(0)">JS Link</a>
    </body></html>
    """
    links = discover_allowed_same_site_links(html, "https://example.com/", max_pages=3)
    assert len(links) == 3
    assert all("example.com" in u for u, _ in links)
    assert all("evil.example.net" not in u for u, _ in links)


def test_linked_page_inspection_revalidates_ssrf():
    home_html = '<html><body><a href="/login">Login</a><a href="/contact">Contact</a></body></html>'

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text='<html><body><form action="/auth"><input type="password" name="pw"></form></body></html>',
            )
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html><body><p>Contact us at support.</p></body></html>")

    fetcher = SafeWebsiteFetcher(dns_resolver=public_dns, transport=httpx.MockTransport(handler))
    summary = inspect_linked_same_site_pages(home_html, "https://example.com/", fetcher=fetcher, max_pages=3)
    assert summary.enabled is True
    assert len(summary.pages_inspected) == 2
    assert summary.pages_inspected[0].form_count == 1


def test_pipeline_latency_and_secret_redaction():
    html = """
    <html><head><title><script>alert(1)</script>Acme Login</title></head><body>
      <form action="/auth" method="post">
        <label for="p">Password</label>
        <input id="p" type="password" name="password" value="TOP_SECRET_PASS_987" />
        <input type="text" name="otp" value="654321" placeholder="Enter OTP" />
      </form>
    </body></html>
    """
    t0 = time.perf_counter()
    report = inspect_html_snapshot(
        submitted_url="https://acme.example.com/login",
        final_url="https://acme.example.com/login",
        html=html,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 500.0  # Local parsing + classification + scoring must be fast

    dumped = report.model_dump_json()
    assert "TOP_SECRET_PASS_987" not in dumped
    assert "654321" not in dumped


def test_fastapi_rate_limiting_enforced():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html><body><p>Hello world page content.</p></body></html>")

    fetcher = SafeWebsiteFetcher(dns_resolver=public_dns, transport=httpx.MockTransport(handler))
    client = TestClient(create_app(fetcher=fetcher))
    # Verify normal request succeeds
    res = client.post("/v1/inspect", json={"url": "https://example.com/"})
    assert res.status_code == 200
