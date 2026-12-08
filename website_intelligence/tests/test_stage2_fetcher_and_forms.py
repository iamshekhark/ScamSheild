"""
Stage 2 Tests: Safe Static Website Fetcher (Phase 1) & HTML Form Extractor (Phase 2).
Uses httpx.MockTransport and synthetic fixtures — zero live external network calls.
"""

import os
import sys
import httpx
import pytest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from website_intelligence.fetcher import (
    SafeWebsiteFetcher,
    is_private_or_reserved_target,
    parse_nonstandard_ipv4,
)
from website_intelligence.form_extractor import extract_forms_from_html
from website_intelligence.models import InspectionCompletenessStatus


def public_dns_resolver(host: str, port: int):
    return ["93.184.216.34"]


# ---------------------------------------------------------------------------
# Phase 1: SSRF, DNS Rebinding, Redirect, Size Cap & Completeness Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "sub.localhost",
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "metadata.google.internal",
        "metadata",
        "internal.local",
        "service.internal",
        "2130706433",
        "0x7f.0.0.1",
        "0177.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_ssrf_blocks_private_reserved_and_obfuscated_hosts(host: str):
    assert is_private_or_reserved_target(host) is True


def test_parse_nonstandard_ipv4_allows_public_ip():
    ip = parse_nonstandard_ipv4("93.184.216.34")
    assert str(ip) == "93.184.216.34"
    assert is_private_or_reserved_target("93.184.216.34") is False


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://example.com/file",
        "https://user:pass@example.com/login",
        "https://example.com:8443/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1/admin",
        "http://[::1]/admin",
    ],
)
def test_fetcher_blocks_unsafe_schemes_ports_creds_and_ssrf(bad_url: str):
    fetcher = SafeWebsiteFetcher(dns_resolver=public_dns_resolver)
    res = fetcher.fetch(bad_url)
    assert res.completeness.inspection_completeness == InspectionCompletenessStatus.BLOCKED
    assert res.completeness.response_fetch_complete is False
    assert res.error is not None


def test_fetcher_blocks_dns_rebinding_resolution():
    def evil_dns(host: str, port: int):
        return ["127.0.0.1"]

    fetcher = SafeWebsiteFetcher(dns_resolver=evil_dns)
    res = fetcher.fetch("https://rebind.example.com/login")
    assert res.completeness.inspection_completeness == InspectionCompletenessStatus.BLOCKED
    assert "rebinding" in (res.error or "").lower()


def test_fetcher_fails_closed_on_dns_failure():
    def failing_dns(host: str, port: int):
        raise OSError("NXDOMAIN")

    fetcher = SafeWebsiteFetcher(dns_resolver=failing_dns)
    res = fetcher.fetch("https://nonexistent.example.invalid/")
    assert res.completeness.inspection_completeness == InspectionCompletenessStatus.UNREACHABLE
    assert res.completeness.response_fetch_complete is False


def test_fetcher_blocks_redirect_to_private_ip():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    fetcher = SafeWebsiteFetcher(
        dns_resolver=public_dns_resolver,
        transport=httpx.MockTransport(handler),
    )
    res = fetcher.fetch("https://example.com/start")
    assert res.completeness.inspection_completeness == InspectionCompletenessStatus.BLOCKED
    assert res.completeness.response_fetch_complete is False


def test_fetcher_enforces_max_redirects_and_loop_detection():
    def loop_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(302, headers={"Location": "https://example.com/b"})
        return httpx.Response(302, headers={"Location": "https://example.com/a"})

    fetcher = SafeWebsiteFetcher(
        dns_resolver=public_dns_resolver,
        transport=httpx.MockTransport(loop_handler),
    )
    res = fetcher.fetch("https://example.com/a")
    assert res.completeness.inspection_completeness == InspectionCompletenessStatus.BLOCKED
    assert "loop" in (res.error or "").lower()


def test_fetcher_truncates_oversized_response_and_marks_truncated():
    big_html = "<html><body>" + ("A" * 4096) + "</body></html>"

    def big_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text=big_html)

    fetcher = SafeWebsiteFetcher(
        max_body_bytes=512,
        dns_resolver=public_dns_resolver,
        transport=httpx.MockTransport(big_handler),
    )
    res = fetcher.fetch("https://example.com/large")
    assert res.truncated is True
    assert res.bytes_read == 512
    assert res.completeness.response_truncated is True
    assert res.completeness.response_fetch_complete is False
    assert res.completeness.static_html_analysis_complete is False
    assert res.completeness.inspection_completeness == InspectionCompletenessStatus.TRUNCATED


@pytest.mark.parametrize(
    "status_code,body,ct,expected_status",
    [
        (401, "<html><body>Unauthorized</body></html>", "text/html", InspectionCompletenessStatus.AUTHENTICATION_REQUIRED),
        (403, "<html><body>Forbidden</body></html>", "text/html", InspectionCompletenessStatus.BLOCKED),
        (200, "<html><head><title>Just a moment...</title></head><body><div class='cf-challenge'>Verify you are human</div></body></html>", "text/html", InspectionCompletenessStatus.CAPTCHA_PROTECTED),
        (200, "<html><body><div id='root'></div><script src='/app.js'></script></body></html>", "text/html", InspectionCompletenessStatus.PARTIAL),
        (200, "%PDF-1.7 binary", "application/pdf", InspectionCompletenessStatus.UNSUPPORTED_CONTENT),
        (200, "<html><head><title>Login</title></head><body><p>Welcome back to our portal, please sign in below.</p><form><input type='email'></form></body></html>", "text/html", InspectionCompletenessStatus.COMPLETE_STATIC),
    ],
)
def test_fetcher_completeness_status_classification(status_code, body, ct, expected_status):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, headers={"Content-Type": ct}, text=body)

    fetcher = SafeWebsiteFetcher(
        dns_resolver=public_dns_resolver,
        transport=httpx.MockTransport(handler),
    )
    res = fetcher.fetch("https://example.com/page")
    assert res.completeness.inspection_completeness == expected_status


# ---------------------------------------------------------------------------
# Phase 2: Comprehensive HTML Form Extraction Tests
# ---------------------------------------------------------------------------


def test_form_extractor_newsletter_and_login_with_hidden_csrf():
    html = """
    <html><body>
      <form id="newsletter-form" name="newsletter" action="/subscribe" method="post">
        <label for="news-email">Email Address</label>
        <input id="news-email" name="email" type="email" placeholder="you@example.com" required autocomplete="email" />
        <input type="hidden" name="csrf_token" value="tok_abc123" />
        <button type="submit">Subscribe</button>
      </form>
      <form id="login-form" action="https://auth.example.com/login" method="POST" autocomplete="on">
        <fieldset>
          <legend>Account Credentials</legend>
          <label>Username <input type="text" name="username" minlength="3" maxlength="64" required /></label>
          <label for="pwd">Password</label>
          <input id="pwd" type="password" name="password" value="SuperSecretValue999!" aria-describedby="pwd-help" required />
          <span id="pwd-help">Must be at least 8 characters</span>
        </fieldset>
        <input type="submit" value="Sign In" />
      </form>
    </body></html>
    """
    res = extract_forms_from_html(html, "https://example.com/home")
    assert res.total_forms == 2

    f0 = res.forms[0]
    assert f0.form_identifier == "newsletter-form"
    assert f0.action_url == "https://example.com/subscribe"
    assert f0.normalized_action_hostname == "example.com"
    assert f0.is_relative_action is True
    assert f0.origin_relationship == "same_origin"
    assert f0.http_method == "POST"
    assert f0.hidden_field_count == 1
    assert f0.visible_input_count == 1
    assert f0.inputs[0].associated_label == "Email Address"
    assert f0.inputs[0].required is True
    assert f0.inputs[0].autocomplete == "email"
    assert len(f0.buttons) == 1
    assert f0.buttons[0].text == "Subscribe"

    f1 = res.forms[1]
    assert f1.action_url == "https://auth.example.com/login"
    assert f1.normalized_action_hostname == "auth.example.com"
    assert f1.origin_relationship == "cross_origin"
    assert f1.fieldsets[0].legend == "Account Credentials"
    pwd_field = [i for i in f1.inputs if i.input_type == "password"][0]
    assert pwd_field.associated_label == "Password"
    assert pwd_field.aria_description == "Must be at least 8 characters"
    assert pwd_field.fieldset_legend == "Account Credentials"
    assert pwd_field.value_present is True

    # Privacy invariant: secret value must NEVER appear in serialized output
    serialized = res.model_dump_json()
    assert "SuperSecretValue999!" not in serialized
    assert "tok_abc123" not in serialized


def test_form_extractor_select_textarea_orphan_and_malformed_html():
    html = """
    <html><body>
      <form action="javascript:void(0)">
        <label for="country">Country</label>
        <select id="country" name="country">
          <option value="in" selected>India</option>
          <option value="us">United States</option>
        </select>
        <textarea name="notes" placeholder="Enter notes" readonly></textarea>
      </form>
      <input type="tel" name="orphan_phone" aria-label="Phone Number" pattern="[0-9]{10}" />
    """
    res = extract_forms_from_html(html, "https://example.org/contact")
    assert res.total_forms == 1
    assert res.forms[0].origin_relationship == "invalid"
    assert res.forms[0].inputs[0].tag_name == "select"
    assert len(res.forms[0].inputs[0].options) == 2
    assert res.forms[0].inputs[0].options[0].selected is True
    assert res.forms[0].inputs[1].tag_name == "textarea"
    assert res.forms[0].inputs[1].readonly is True

    assert len(res.orphan_inputs) == 1
    assert res.orphan_inputs[0].input_type == "tel"
    assert res.orphan_inputs[0].aria_label == "Phone Number"
    assert res.orphan_inputs[0].pattern == "[0-9]{10}"
