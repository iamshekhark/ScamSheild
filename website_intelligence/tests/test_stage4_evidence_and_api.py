"""
Stage 4 Tests: Unified Evidence Engine, Brand Impersonation, Social Engineering,
Controlled Synthetic Fixtures (Phase 14.2), and FastAPI Service Contract (Phase 11).
"""

import os
import sys
import httpx
from fastapi.testclient import TestClient

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from website_intelligence.evidence_engine import inspect_html_snapshot, inspect_website_static
from website_intelligence.fetcher import SafeWebsiteFetcher
from website_intelligence.service import create_app


def public_dns(host: str, port: int):
    return ["93.184.216.34"]


def test_legitimate_newsletter_and_login_not_flagged_malicious():
    newsletter_html = """
    <html><head><title>Weekly Tech Digest</title></head><body>
      <h1>Subscribe to our newsletter</h1>
      <p>Get curated engineering articles every Friday.</p>
      <form id="news" action="/subscribe" method="post">
        <label for="em">Email</label>
        <input id="em" type="email" name="email" required />
        <button type="submit">Subscribe</button>
      </form>
    </body></html>
    """
    r1 = inspect_html_snapshot(
        submitted_url="https://techdigest.example.org/",
        final_url="https://techdigest.example.org/",
        html=newsletter_html,
    )
    assert r1.risk.verdict == "SAFE SIGNALS DETECTED"
    assert r1.risk.score == 0
    assert "Email" in r1.plain_language_summary.what_website_asks

    login_html = """
    <html><head><title>Sign In - Acme Portal</title></head><body>
      <h1>Acme Portal Sign In</h1>
      <p>Enter your credentials to access your workspace.</p>
      <form id="login" action="/auth/login" method="post">
        <label for="u">Email</label><input id="u" type="email" name="email" />
        <label for="p">Password</label><input id="p" type="password" name="password" />
        <button type="submit">Sign In</button>
      </form>
    </body></html>
    """
    r2 = inspect_html_snapshot(
        submitted_url="https://acme.example.com/login",
        final_url="https://acme.example.com/login",
        html=login_html,
    )
    assert r2.risk.verdict == "SAFE SIGNALS DETECTED"
    assert r2.risk.score == 0
    assert r2.page_context.page_intent == "normal_authentication"


def test_legitimate_official_google_login_verified_ownership():
    html = """
    <html><head><title>Sign in - Google Accounts</title></head><body>
      <h1>Sign in with Google</h1>
      <p>Use your Google Account to continue.</p>
      <form action="/signin/v2/challenge" method="post">
        <input type="email" name="identifier" aria-label="Email or phone" />
        <input type="password" name="Passwd" aria-label="Enter your password" />
      </form>
    </body></html>
    """
    r = inspect_html_snapshot(
        submitted_url="https://accounts.google.com/signin",
        final_url="https://accounts.google.com/signin",
        html=html,
    )
    assert r.brand_analysis.domain_ownership_verified is True
    assert r.brand_analysis.verified_brand == "Google"
    assert r.brand_analysis.domain_impersonation_suspected is False
    assert r.risk.verdict == "SAFE SIGNALS DETECTED"


def test_fake_google_login_with_external_submission_is_critical():
    html = """
    <html><head><title>Google Account Security Alert</title></head><body>
      <h1>Google Account Suspended</h1>
      <p>Your account will be deactivated within 24 hours. Verify immediately.</p>
      <form id="phish" action="https://g00gle-verify.xyz/steal" method="post">
        <label for="em">Gmail Address</label><input id="em" type="email" name="email" />
        <label for="pw">Password</label><input id="pw" type="password" name="password" />
        <label for="otp">OTP</label><input id="otp" type="text" name="otp" placeholder="6-digit SMS OTP" />
      </form>
    </body></html>
    """
    r = inspect_html_snapshot(
        submitted_url="https://security-notice.example.com/google",
        final_url="https://security-notice.example.com/google",
        html=html,
    )
    assert r.brand_analysis.domain_ownership_verified is False
    assert r.brand_analysis.domain_impersonation_suspected is True
    assert r.brand_analysis.brand_visually_imitated == "Google"
    assert r.risk.verdict == "CRITICAL RISK"
    assert r.risk.score >= 90
    rule_ids = set(r.risk.deterministic_rule_ids)
    assert "CROSS_ORIGIN_CREDENTIAL_SUBMISSION" in rule_ids
    assert "BRAND_IMPERSONATION_SUSPECTED" in rule_ids


def test_google_forms_ordinary_vs_credential_harvesting():
    ordinary_gf = """
    <html><head><title>Event RSVP Form</title></head><body>
      <h1>Annual Tech Meetup RSVP</h1>
      <p>Please provide your name and email for seating.</p>
      <form action="https://docs.google.com/forms/d/e/123/formResponse" method="post">
        <input type="text" name="full_name" placeholder="Full Name" />
        <input type="email" name="email" placeholder="Email" />
      </form>
    </body></html>
    """
    r_ok = inspect_html_snapshot(
        submitted_url="https://meetup.example.org/rsvp",
        final_url="https://meetup.example.org/rsvp",
        html=ordinary_gf,
    )
    assert r_ok.risk.score == 0
    assert r_ok.risk.verdict == "SAFE SIGNALS DETECTED"

    phish_gf = """
    <html><head><title>Bank KYC Update</title></head><body>
      <h1>Urgent KYC Verification</h1>
      <form action="https://docs.google.com/forms/d/e/999/formResponse" method="post">
        <input type="password" name="password" placeholder="NetBanking Password" />
        <input type="text" name="otp" placeholder="Enter OTP" />
      </form>
    </body></html>
    """
    r_bad = inspect_html_snapshot(
        submitted_url="https://kyc-help.example.org/",
        final_url="https://kyc-help.example.org/",
        html=phish_gf,
    )
    assert r_bad.risk.score >= 70
    assert r_bad.risk.verdict in ("HIGH RISK", "CRITICAL RISK")


def test_benign_security_blog_with_negation_not_flagged():
    blog_html = """
    <html><head><title>How to Spot Phishing Scams</title></head><body>
      <h1>Stay Safe Online</h1>
      <p>Never share your OTP, password, or bank PIN with anyone claiming your account is suspended.</p>
    </body></html>
    """
    r = inspect_html_snapshot(
        submitted_url="https://securityblog.example.com/otp-safety",
        final_url="https://securityblog.example.com/otp-safety",
        html=blog_html,
    )
    assert r.page_context.negation_guard_triggered is True
    assert r.risk.score == 0
    assert r.risk.verdict == "SAFE SIGNALS DETECTED"


def test_fastapi_inspect_endpoint_and_incomplete_handling():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/spa":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<html><body><div id='root'></div><script src='/bundle.js'></script></body></html>",
            )
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="<html><head><title>Contact Us</title></head><body><p>Reach out to our support team anytime.</p><form action='/send'><input type='email' name='email'></form></body></html>",
        )

    fetcher = SafeWebsiteFetcher(
        dns_resolver=public_dns,
        transport=httpx.MockTransport(handler),
    )
    client = TestClient(create_app(fetcher=fetcher))

    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    res_ok = client.post("/v1/inspect", json={"url": "https://example.com/contact"})
    assert res_ok.status_code == 200
    body_ok = res_ok.json()
    assert body_ok["schema_version"] == "1.0"
    assert body_ok["risk"]["verdict"] == "SAFE SIGNALS DETECTED"
    assert len(body_ok["forms"]) == 1

    res_spa = client.post("/v1/inspect", json={"url": "https://example.com/spa"})
    assert res_spa.status_code == 200
    body_spa = res_spa.json()
    assert body_spa["inspection"]["inspection_completeness"] == "PARTIAL"
    assert body_spa["risk"]["verdict"] == "UNVERIFIED_INCOMPLETE"

    res_ssrf = client.post("/v1/inspect", json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert res_ssrf.status_code == 200
    body_ssrf = res_ssrf.json()
    assert body_ssrf["inspection"]["inspection_completeness"] == "BLOCKED"
    assert body_ssrf["risk"]["verdict"] == "UNABLE TO INSPECT"
    assert body_ssrf["risk"]["score"] is None
