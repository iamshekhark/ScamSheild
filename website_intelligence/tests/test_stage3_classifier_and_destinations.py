"""
Stage 3 Tests: Sensitive Information Field Classifier (Phase 3) &
Form Submission Destination Analyzer (Phase 4).
"""

import os
import sys
import pytest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from website_intelligence.destination_analyzer import (
    analyze_all_form_destinations,
    get_registrable_domain,
)
from website_intelligence.field_classifier import classify_form_fields
from website_intelligence.form_extractor import extract_forms_from_html
from website_intelligence.models import (
    DestinationClassification,
    SensitiveFieldCategory,
)


def test_field_classifier_13_categories_and_contextual_otp():
    html = """
    <html><body>
      <form id="kyc-form" action="/submit" method="post">
        <label for="fname">Full Name</label>
        <input id="fname" type="text" name="full_name" />

        <label for="mail">Gmail Address</label>
        <input id="mail" type="email" name="email" />

        <label for="mob">Mobile Number</label>
        <input id="mob" type="tel" name="phone" />

        <label for="pwd">Login Password</label>
        <input id="pwd" type="password" name="password" />

        <label for="vcode">Verification Code</label>
        <input id="vcode" type="text" name="verification_code" placeholder="Enter 6-digit SMS OTP" />

        <label for="acct">Bank Account Number</label>
        <input id="acct" type="text" name="bank_account" />

        <label for="cc">Card Number</label>
        <input id="cc" type="text" name="card_number" autocomplete="cc-number" />

        <label for="upi">UPI ID</label>
        <input id="upi" type="text" name="upi_id" placeholder="name@okaxis" />

        <label for="pan">PAN Card Number</label>
        <input id="pan" type="text" name="pan_number" />

        <label for="addr">Residential Address</label>
        <input id="addr" type="text" name="street_address" />

        <label for="dob">Date of Birth</label>
        <input id="dob" type="date" name="dob" />

        <label for="doc">Upload ID Document</label>
        <input id="doc" type="file" name="id_doc" />
      </form>
    </body></html>
    """
    extracted = extract_forms_from_html(html, "https://example.com/kyc")
    classified = classify_form_fields(extracted.forms)
    by_name = {f.field_name: f for f in classified}

    assert by_name["full_name"].category == SensitiveFieldCategory.IDENTITY
    assert by_name["email"].category == SensitiveFieldCategory.EMAIL
    assert by_name["phone"].category == SensitiveFieldCategory.PHONE
    assert by_name["password"].category == SensitiveFieldCategory.PASSWORD
    assert by_name["verification_code"].category == SensitiveFieldCategory.OTP
    assert by_name["bank_account"].category == SensitiveFieldCategory.BANKING
    assert by_name["card_number"].category == SensitiveFieldCategory.PAYMENT_CARD
    assert by_name["upi_id"].category == SensitiveFieldCategory.UPI
    assert by_name["pan_number"].category == SensitiveFieldCategory.GOVERNMENT_ID
    assert by_name["street_address"].category == SensitiveFieldCategory.ADDRESS
    assert by_name["dob"].category == SensitiveFieldCategory.PERSONAL_INFORMATION
    assert by_name["id_doc"].category == SensitiveFieldCategory.FILE_UPLOAD


def test_generic_code_and_promo_code_not_misclassified_as_otp():
    html = """
    <html><body>
      <form id="checkout" action="/apply" method="post">
        <label for="promo">Promo Code</label>
        <input id="promo" type="text" name="code" placeholder="Enter discount code" />
        <label for="zip">Postal Code</label>
        <input id="zip" type="text" name="postal_code" />
      </form>
    </body></html>
    """
    extracted = extract_forms_from_html(html, "https://shop.example.com/cart")
    classified = classify_form_fields(extracted.forms)
    categories = {f.field_name: f.category for f in classified}
    assert categories["code"] != SensitiveFieldCategory.OTP
    assert categories["postal_code"] == SensitiveFieldCategory.ADDRESS


@pytest.mark.parametrize(
    "host,expected",
    [
        ("login.example.com", "example.com"),
        ("auth.service.co.uk", "service.co.uk"),
        ("netbanking.sbi.co.in", "sbi.co.in"),
        ("sub.portal.com.au", "portal.com.au"),
        ("192.168.1.1", "192.168.1.1"),
    ],
)
def test_psl_registrable_domain_extraction(host: str, expected: str):
    assert get_registrable_domain(host) == expected


def test_destination_analyzer_all_classifications():
    html = """
    <html><body>
      <form id="same" action="/login" method="post"><input type="password" name="pw" /></form>
      <form id="sub" action="https://auth.example.co.in/login" method="post"><input type="password" name="pw" /></form>
      <form id="gform" action="https://docs.google.com/forms/d/e/123/formResponse" method="post"><input type="email" name="e" /></form>
      <form id="unknown" action="https://collector-partner.org/hook" method="post"><input type="email" name="e" /></form>
      <form id="phish_lookalike" action="https://g00gle-verify.xyz/steal" method="post"><input type="password" name="pw" /></form>
      <form id="invalid" action="javascript:alert(1)" method="post"><input type="text" name="x" /></form>
    </body></html>
    """
    extracted = extract_forms_from_html(html, "https://portal.example.co.in/signin")
    dests = {
        d.form_identifier: d
        for d in analyze_all_form_destinations(extracted.forms, "https://portal.example.co.in/signin")
    }

    assert dests["same"].classification == DestinationClassification.SAME_ORIGIN
    assert dests["sub"].classification == DestinationClassification.SAME_ORGANIZATION_SUBDOMAIN
    assert dests["gform"].classification == DestinationClassification.VERIFIED_THIRD_PARTY_PROVIDER
    assert dests["gform"].third_party_provider == "Google Forms"
    assert dests["unknown"].classification == DestinationClassification.CROSS_ORIGIN_UNKNOWN
    assert dests["phish_lookalike"].classification == DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION
    assert dests["invalid"].classification == DestinationClassification.INVALID_DESTINATION


def test_destination_analyzer_threat_intel_callback():
    html = '<form id="f1" action="https://bad-collector.com/collect" method="post"><input type="password" name="pw" /></form>'
    extracted = extract_forms_from_html(html, "https://example.com/")
    dests = analyze_all_form_destinations(
        extracted.forms,
        "https://example.com/",
        threat_intel_lookup=lambda dom: "PhishTank" if dom == "bad-collector.com" else None,
    )
    assert dests[0].classification == DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION
    assert any("PhishTank" in s for s in dests[0].suspicious_indicators)
