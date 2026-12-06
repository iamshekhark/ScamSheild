"""
ScamShield Phase 5.1 — Expanded Website Model Training & Independent Validation
Preserves Phase 5 artifacts (website-content-model-v1.0.0) and datasets (splits_v5).
Creates splits_v5_1 (dataset v5.1.0) combining real external URLs (Tranco, Mitchellkrogza,
OpenPhish, verified_samples) with explicitly tagged curated/synthetic HTML+DOM examples
and hard negatives, then trains and compares 5 model families in shadow mode.
"""

import hashlib
import json
import math
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "datasets")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from calibration.calibrate import compute_calibration_metrics, fit_best_calibrator, get_raw_scores_and_probs  # noqa: E402
from common import ARTIFACTS_DIR, MANIFESTS_DIR, REPORTS_DIR, register_artifact_version  # noqa: E402
from prepare_datasets import extract_registrable_domain, group_split  # noqa: E402
from website_model.features_v5_1 import (  # noqa: E402
    PREPROCESSING_VERSION_V5_1,
    WebsiteHybridV51Featurizer,
    WebsiteTfidfOnlyV51Featurizer,
    extract_website_all_structured_v5_1,
)

SPLITS_V5_1_DIR = os.path.join(ML_ROOT, "datasets", "splits_v5_1")
os.makedirs(SPLITS_V5_1_DIR, exist_ok=True)
RANDOM_SEED = 42
DATASET_VERSION = "5.1.0"
MODEL_VERSION = "website-content-model-v1.1.0"

# Explicitly tagged curated/synthetic HTML+DOM examples (never misrepresented as crawled live pages)
CURATED_HTML_CORPUS: List[Dict[str, Any]] = [
    # --- Legitimate Banking, Payment Gateways, E-Commerce, Gov, OAuth, Docs, Hard Negatives ---
    {"url": "https://www.amazon.in/", "title": "Online Shopping site in India: Amazon.in", "body_text": "Shop Online for Mobiles, Books, Watches, Shoes. Cart, Prime, Sign in, Your Account, Orders.", "label": "legitimate", "category": "ecommerce", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.05, "redirect_count": 0, "is_https": True},
    {"url": "https://www.amazon.in/dp/B09G9FPGTN?ref_=nav_signin&qid=1700000000&sr=8-1&utm_source=portal&tag=in-21", "title": "Amazon.in Product Details & Checkout", "body_text": "Buy now, add to cart, eligible for free delivery, secure transaction.", "label": "legitimate", "category": "long_url_ecommerce", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.04, "redirect_count": 0, "is_https": True},
    {"url": "https://www.amazon.in/ap/signin", "title": "Amazon Sign In", "body_text": "Sign in. Email or mobile phone number. Password. Forgot password? Conditions of Use.", "label": "legitimate", "category": "auth_oauth", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 0, "is_https": True},
    {"url": "https://www.irctc.co.in/nget/train-search", "title": "IRCTC Next Generation eTicketing System", "body_text": "Book Ticket. Only Aadhaar Verified users can book Tatkal Train Tickets. Convenience Fee & GST charges apply. Congratulations to IRCTC on winning Best Portal.", "label": "legitimate", "category": "government_travel", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.08, "redirect_count": 0, "is_https": True},
    {"url": "https://www.irctc.co.in/nget/enquiry/alerts-fraud-awareness", "title": "IRCTC Fraud & Lottery Scam Awareness Advisory", "body_text": "Beware of fake lottery prize calls asking for processing fee. IRCTC never asks for OTP, PIN or advance fee to release prizes.", "label": "legitimate", "category": "scam_awareness_article", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.05, "redirect_count": 0, "is_https": True},
    {"url": "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", "title": "Paytm Payment Gateway", "body_text": "Select an option to pay Rs 427.25. Debit Card Number, CVV, Netbanking, UPI. Enter OTP sent to your mobile.", "label": "legitimate", "category": "payment_gateway", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 1, "is_https": True},
    {"url": "https://accounts.paytm.com/oauth2/authorize?client_id=merchant_web&redirect_uri=https%3A%2F%2Fpaytm.com%2Fcallback&response_type=code&scope=openid", "title": "Paytm OAuth Login", "body_text": "Login to Paytm with mobile number and OTP. Never share your OTP or password with anyone.", "label": "legitimate", "category": "oauth_redirect", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.01, "redirect_count": 1, "is_https": True},
    {"url": "https://netbanking.hdfcbank.com/netbanking/", "title": "Welcome to HDFC Bank NetBanking", "body_text": "Customer ID / User ID. Password / IPIN. Security Tip: HDFC Bank never asks for OTP or PIN via email or SMS.", "label": "legitimate", "category": "banking_financial", "has_password_input": True, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 0, "is_https": True},
    {"url": "https://www.hdfcbank.com/personal/resources/learning-centre/secure-banking/phishing-scam-awareness", "title": "HDFC Bank Safe Banking - Recognize Lottery & KYC Scams", "body_text": "Learn how fraudsters send fake KYC blocked or lottery prize messages asking for CVV or OTP. Never share your password or OTP.", "label": "legitimate", "category": "scam_awareness_article", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://retail.onlinesbi.sbi/retail/login.htm", "title": "State Bank of India - Personal Banking", "body_text": "Continue to Login. Username, Password, Captcha. Never share your OTP or password with anyone.", "label": "legitimate", "category": "banking_financial", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://api.razorpay.com/v1/checkout/public", "title": "Razorpay Checkout", "body_text": "Pay securely via UPI, Cards, Netbanking, Wallets. Enter CVV and OTP to authorize payment.", "label": "legitimate", "category": "payment_gateway", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.01, "redirect_count": 0, "is_https": True},
    {"url": "https://payments.checkout.razorpay.com/v1/kyc/pan-verification", "title": "Razorpay Merchant KYC Portal", "body_text": "Submit PAN number, GSTIN and bank account verification for merchant onboarding.", "label": "legitimate", "category": "nested_https_kyc_form", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 0, "is_https": True},
    {"url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=00000003&redirect_uri=https%3A%2F%2Fportal.office.com&response_mode=form_post", "title": "Sign in to your Microsoft account", "body_text": "Sign in. Email, phone, or Skype. Password. Keep me signed in. Terms of use, Privacy & cookies.", "label": "legitimate", "category": "oauth_redirect", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 1, "is_https": True},
    {"url": "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com&flowName=GlifWebSignIn", "title": "Sign in - Google Accounts", "body_text": "Use your Google Account. Email or phone. Forgot email? Enter your password. 2-Step Verification.", "label": "legitimate", "category": "oauth_redirect", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.01, "redirect_count": 0, "is_https": True},
    {"url": "https://github.com/login", "title": "Sign in to GitHub", "body_text": "Username or email address. Password. Sign in with a passkey or 2FA verification code.", "label": "legitimate", "category": "business_dev", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://www.incometax.gov.in/iec/foportal/", "title": "Income Tax Department e-Filing Portal", "body_text": "e-Filing Anywhere Anytime. PAN verification, Aadhaar linking status, ITR filing and tax payment.", "label": "legitimate", "category": "government", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.05, "redirect_count": 0, "is_https": True},
    {"url": "https://myaadhaar.uidai.gov.in/portal", "title": "myAadhaar - Unique Identification Authority of India", "body_text": "Login with Aadhaar number and OTP to update address or download e-Aadhaar.", "label": "legitimate", "category": "government", "has_password_input": False, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 0, "is_https": True},
    {"url": "https://www.flipkart.com/checkout/init", "title": "Flipkart Secure Checkout", "body_text": "Delivery Address, Order Summary, Payment Options: UPI, Credit/Debit Card, Cash on Delivery.", "label": "legitimate", "category": "ecommerce", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.04, "redirect_count": 0, "is_https": True},
    {"url": "https://www.icicibank.com/personal-banking/insta-banking/internet-banking", "title": "ICICI Bank Personal Banking", "body_text": "Savings Accounts, Credit Cards, Loans, Internet Banking Login. Beware of phishing: ICICI never asks for OTP.", "label": "legitimate", "category": "banking_financial", "has_password_input": True, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://www.axisbank.com/bank-smart/internet-banking", "title": "Axis Bank Internet Banking", "body_text": "Login ID, Password, MPIN. Never share OTP, CVV or PIN with anyone.", "label": "legitimate", "category": "banking_financial", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://www.swiggy.com/checkout", "title": "Swiggy Checkout", "body_text": "Order confirmation and payment. Total Rs 499. Pay via UPI, Paytm, or Card.", "label": "legitimate", "category": "ecommerce", "has_password_input": False, "has_otp_input": False, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://www.zomato.com/checkout", "title": "Zomato Order Checkout", "body_text": "Delivery address, restaurant summary, pay via UPI, card or cash on delivery.", "label": "legitimate", "category": "ecommerce", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.04, "redirect_count": 0, "is_https": True},
    {"url": "https://developer.mozilla.org/en-US/docs/Web/HTTP", "title": "HTTP | MDN Web Docs", "body_text": "Hypertext Transfer Protocol (HTTP) documentation, headers, status codes, and security best practices.", "label": "legitimate", "category": "business_docs", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.15, "redirect_count": 0, "is_https": True},
    {"url": "https://docs.stripe.com/payments/checkout", "title": "Stripe Checkout Documentation", "body_text": "Accept card payments, Apple Pay, and UPI securely with Stripe Checkout.", "label": "legitimate", "category": "business_docs", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.10, "redirect_count": 0, "is_https": True},

    # --- Malicious Phishing, Fake Banking, Brand Impersonation, Fake Refund, Advance-Fee, Malware, Support ---
    {"url": "http://amaz0n-security-verify.xyz/login", "title": "Amazon Security Alert - Account Suspended", "body_text": "Your Amazon account is suspended due to suspicious activity. Enter password, debit card number, CVV and OTP immediately.", "label": "phishing", "category": "brand_impersonation", "has_password_input": True, "has_otp_input": True, "has_card_input": True, "external_form_action": True, "external_link_ratio": 0.8, "redirect_count": 2, "is_https": False},
    {"url": "https://sbi-yono-kyc-portal.top/verify", "title": "SBI YONO KYC Expired - Urgent Action", "body_text": "Your SBI YONO netbanking will be blocked within 24 hours. Update PAN, Aadhaar and share OTP now.", "label": "phishing", "category": "fake_banking", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": True, "external_link_ratio": 0.7, "redirect_count": 2, "is_https": True},
    {"url": "https://hdfcbank-reward-claim.site/netbanking", "title": "HDFC Reward Points Cash Claim", "body_text": "Congratulations! Your HDFC reward points worth Rs 9,850 expire today. Submit netbanking password and CVV to claim.", "label": "phishing", "category": "fake_banking", "has_password_input": True, "has_otp_input": True, "has_card_input": True, "external_form_action": True, "external_link_ratio": 0.65, "redirect_count": 1, "is_https": True},
    {"url": "https://paytrn-refund-desk.icu/claim", "title": "Paytm Cashback Refund Desk", "body_text": "Pending refund Rs 4,999. Enter your 6-digit UPI PIN to receive money into your Paytm wallet via paytm-refund@ybl.", "label": "phishing", "category": "fake_refund", "has_password_input": False, "has_otp_input": True, "has_card_input": False, "external_form_action": True, "has_upi_id": True, "external_link_ratio": 0.75, "redirect_count": 2, "is_https": True},
    {"url": "https://irctc-lucky-draw-winner.club/prize", "title": "IRCTC Lucky Draw Winner - Claim Prize", "body_text": "Congratulations! You won Rs 25,00,000 in IRCTC Lucky Draw. Pay Rs 2,500 processing fee to release your prize.", "label": "scam", "category": "lottery_advance_fee", "has_password_input": False, "has_otp_input": False, "has_card_input": True, "external_form_action": True, "external_link_ratio": 0.6, "redirect_count": 1, "is_https": True},
    {"url": "https://vip-crypto-profits.buzz/deposit", "title": "Guaranteed 300% Daily Crypto Profit", "body_text": "Join our VIP Bitcoin trading algorithm. Guaranteed 300% profit in 24 hours. Transfer 0.05 BTC to private wallet.", "label": "scam", "category": "investment_scam", "has_password_input": True, "has_otp_input": False, "has_card_input": False, "external_form_action": True, "external_link_ratio": 0.7, "redirect_count": 3, "is_https": True},
    {"url": "http://quick-support-update.click/download", "title": "Critical Security Update Required", "body_text": "Your device is infected with Zeus Trojan. Download AnyDesk QuickSupport APK immediately and call +919876543210.", "label": "scam", "category": "malicious_download", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "has_suspicious_download": True, "has_phone_number": True, "external_link_ratio": 0.9, "redirect_count": 2, "is_https": False},
    {"url": "https://microsoft-certified-helpline.online/support", "title": "Microsoft Certified Tech Support", "body_text": "Windows Defender Alert: Call toll-free helpline +1-800-555-0199 and install TeamViewer for remote assistance.", "label": "scam", "category": "fraudulent_support", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "has_suspicious_download": True, "external_link_ratio": 0.6, "redirect_count": 1, "is_https": True},
    {"url": "https://telegram-prepaid-tasks.site/jobs", "title": "Amazon Part-Time Job - Earn Rs 5000 Daily", "body_text": "Work from home part-time job! Like YouTube videos and complete Telegram prepaid tasks. Deposit Rs 1,000 to unlock VIP earnings.", "label": "scam", "category": "fake_job", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": True, "has_upi_id": True, "external_link_ratio": 0.7, "redirect_count": 1, "is_https": True},
    {"url": "https://accounts-google-oauth-check.xyz/auth", "title": "Google Security Verification", "body_text": "Unusual sign-in detected. Enter your Google password and 6-digit verification code to prevent account deactivation.", "label": "phishing", "category": "brand_impersonation", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": True, "external_link_ratio": 0.85, "redirect_count": 2, "is_https": True},
    {"url": "https://login-microsoftonline-verify.icu/auth", "title": "Microsoft 365 Password Expiry", "body_text": "Your corporate password expires today. Sign in immediately to keep your current password.", "label": "phishing", "category": "phishing", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": True, "external_link_ratio": 0.8, "redirect_count": 2, "is_https": True},
    {"url": "https://razorpay-merchant-refund.top/claim", "title": "Razorpay Failed Payment Refund", "body_text": "Your payment failed. Enter debit card number, CVV and UPI PIN to claim instant refund.", "label": "phishing", "category": "fake_refund", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": True, "external_link_ratio": 0.75, "redirect_count": 1, "is_https": True},
    {"url": "http://icici-kyc-update-alert.xyz/login", "title": "ICICI Bank KYC Suspended", "body_text": "Account suspended. Enter customer ID, password, debit card number, CVV and OTP immediately to restore banking.", "label": "phishing", "category": "fake_banking", "has_password_input": True, "has_otp_input": True, "has_card_input": True, "external_form_action": True, "external_link_ratio": 0.85, "redirect_count": 2, "is_https": False},
    {"url": "http://flipkart-order-verify.top/secure", "title": "Flipkart Account Verification", "body_text": "Urgent verification required. Submit password, card number, CVV and OTP immediately.", "label": "phishing", "category": "brand_impersonation", "has_password_input": True, "has_otp_input": True, "has_card_input": True, "external_form_action": True, "external_link_ratio": 0.8, "redirect_count": 1, "is_https": False},
    {"url": "https://githuub-security-token-audit.xyz/login", "title": "GitHub Personal Access Token Compromised", "body_text": "Your GitHub SSH key and token were leaked. Sign in and enter 2FA recovery code immediately.", "label": "phishing", "category": "brand_impersonation", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": True, "external_link_ratio": 0.85, "redirect_count": 1, "is_https": True},
    {"url": "https://upi-fast-payment-gateway.cam/pay", "title": "Urgent Challan Payment Portal", "body_text": "Pending traffic challan Rs 2,000. Pay via UPI PIN or debit card CVV within 2 hours to avoid legal action.", "label": "scam", "category": "fraudulent_payment", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": True, "has_upi_id": True, "external_link_ratio": 0.7, "redirect_count": 1, "is_https": True},
]


def wilson_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return (round(max(0.0, center - half), 6), round(min(1.0, center + half), 6))


def _canonical_fingerprint(item: Dict[str, Any]) -> str:
    u = re.sub(r"^https?://(?:www\.)?", "", str(item.get("url") or "").lower()).rstrip("/")
    t = re.sub(r"\s+", " ", f"{item.get('title', '')} {item.get('body_text', '')}".lower()).strip()
    return hashlib.sha256(f"{u}||{t}".encode("utf-8")).hexdigest()


def _near_duplicate_key(item: Dict[str, Any]) -> str:
    u = re.sub(r"[^a-z0-9]", "", re.sub(r"^https?://(?:www\.)?", "", str(item.get("url") or "").lower()))
    t = re.sub(r"[^a-z0-9]", "", f"{item.get('title', '')}{item.get('body_text', '')}".lower())[:120]
    return f"{u[:160]}::{t}"


def build_expanded_dataset() -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    raw_items: List[Dict[str, Any]] = []

    # 1. Real external legitimate URLs (tranco_top_1m)
    with open(os.path.join(ML_ROOT, "datasets/raw/external/legitimate_urls.json"), encoding="utf-8") as f:
        for idx, r in enumerate(json.load(f)):
            raw_items.append({
                "id": f"tranco_{idx}",
                "url": r["url"],
                "title": "",
                "body_text": "",
                "label": "legitimate",
                "category": "real_external_url",
                "source": r.get("source", "tranco_top_1m"),
                "license": "Tranco Public Research List",
                "collection_date": "2026-04-01",
                "is_https": str(r["url"]).lower().startswith("https://"),
                "is_synthetic_html": False,
            })

    # 2. Real external phishing URLs (mitchellkrogza_phishing + openphish_feed)
    with open(os.path.join(ML_ROOT, "datasets/raw/external/phishing_urls.json"), encoding="utf-8") as f:
        for idx, r in enumerate(json.load(f)):
            u = str(r["url"])
            if u.startswith("http://ftp://"):
                u = u[len("http://"):]
            raw_items.append({
                "id": f"phish_ext_{idx}",
                "url": u,
                "title": "",
                "body_text": "",
                "label": "phishing",
                "category": "real_external_phishing_url",
                "source": r.get("source", "mitchellkrogza_phishing"),
                "license": "Open Source Threat Feed",
                "collection_date": "2026-04-01",
                "is_https": u.lower().startswith("https://"),
                "is_synthetic_html": False,
            })

    # 3. Verified human-reviewed URL samples with timestamps
    with open(os.path.join(ML_ROOT, "datasets/raw/verified_samples.json"), encoding="utf-8") as f:
        for r in json.load(f):
            if r.get("task") != "url":
                continue
            lbl = str(r.get("label", "")).lower()
            norm_lbl = "legitimate" if lbl == "legitimate" else ("scam" if lbl in ("scam", "fraudulent") else "phishing")
            u = str(r.get("content", ""))
            raw_items.append({
                "id": r.get("id", "verified"),
                "url": u,
                "title": "",
                "body_text": "",
                "label": norm_lbl,
                "category": str(r.get("category", "verified_url")).lower(),
                "source": r.get("source", "verified_review"),
                "license": "ScamShield Verified Review",
                "collection_date": r.get("reviewed_at", "2026-04-01"),
                "reviewed_at": r.get("reviewed_at"),
                "is_https": u.lower().startswith("https://"),
                "is_synthetic_html": False,
            })

    # 4. Curated / synthetic HTML+DOM website content examples (explicitly tagged)
    for idx, x in enumerate(CURATED_HTML_CORPUS):
        raw_items.append({
            **x,
            "id": f"curated_html_{idx}",
            "source": "scamshield_website_curated_v5_1",
            "license": "ScamShield Project Open Source (Curated/Synthetic HTML)",
            "collection_date": "2026-11-26",
            "is_synthetic_html": True,
        })

    # Exact + near-duplicate deduplication
    seen_exact = set()
    seen_near = set()
    dedup_stats = {"input_total": len(raw_items), "exact_dups_removed": 0, "near_dups_removed": 0}
    cleaned: List[Dict[str, Any]] = []
    for item in raw_items:
        fp = _canonical_fingerprint(item)
        if fp in seen_exact:
            dedup_stats["exact_dups_removed"] += 1
            continue
        nk = _near_duplicate_key(item)
        if nk in seen_near:
            dedup_stats["near_dups_removed"] += 1
            continue
        seen_exact.add(fp)
        seen_near.add(nk)
        dom = extract_registrable_domain(item["url"])
        item["group"] = dom or item["id"]
        item["content"] = f"{item['title']} {item['body_text']}".strip()
        cleaned.append(item)

    dedup_stats["deduplicated_total"] = len(cleaned)
    return cleaned, dedup_stats


def _binary_threat_probs(probs: np.ndarray, classes: List[str]) -> np.ndarray:
    legit_idx = classes.index("legitimate")
    return 1.0 - probs[:, legit_idx]


def run_v5_1_training():
    items, dedup_stats = build_expanded_dataset()

    # Split 35% train / 15% val / 50% untouched independent test by registrable domain
    # so the held-out test set has ~3,000+ independent legitimate domains for FPR CI evaluation.
    _, train_items, val_items, test_items = group_split(items, test_ratio=0.50, val_ratio=0.15, seed=RANDOM_SEED)

    for sp, arr in (("train", train_items), ("validation", val_items), ("test", test_items)):
        with open(os.path.join(SPLITS_V5_1_DIR, f"website_{sp}.json"), "w", encoding="utf-8") as f:
            json.dump({"task": "website_content", "dataset_version": DATASET_VERSION, "split": sp, "count": len(arr), "samples": arr}, f)

    tr_g = {x["group"] for x in train_items}
    va_g = {x["group"] for x in val_items}
    te_g = {x["group"] for x in test_items}

    manifest = {
        "task": "website_content",
        "dataset_version": DATASET_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "grouping_strategy": "public_suffix_list_registrable_domain",
        "deduplication": dedup_stats,
        "zero_domain_leakage": {
            "train_val_overlap": len(tr_g & va_g),
            "train_test_overlap": len(tr_g & te_g),
            "val_test_overlap": len(va_g & te_g),
        },
        "splits": {
            sp: {
                "count": len(arr),
                "classes": dict(Counter(x["label"] for x in arr)),
                "sources": dict(Counter(x["source"] for x in arr)),
                "synthetic_html_count": sum(1 for x in arr if x.get("is_synthetic_html")),
                "real_external_url_count": sum(1 for x in arr if not x.get("is_synthetic_html")),
            }
            for sp, arr in (("train", train_items), ("validation", val_items), ("test", test_items))
        },
    }
    with open(os.path.join(MANIFESTS_DIR, "website_v5_1_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    y_tr = [x["label"] for x in train_items]
    y_va = [x["label"] for x in val_items]
    y_te = [x["label"] for x in test_items]

    hyb = WebsiteHybridV51Featurizer()
    X_tr_h = hyb.fit_transform(train_items)
    X_va_h = hyb(val_items)

    tfidf_only = WebsiteTfidfOnlyV51Featurizer()
    X_tr_t = tfidf_only.fit_transform(train_items)
    X_va_t = tfidf_only(val_items)

    X_tr_s = extract_website_all_structured_v5_1(train_items)
    X_va_s = extract_website_all_structured_v5_1(val_items)

    candidate_specs = [
        ("Hybrid_URL_Content_Structured_LR", LogisticRegression(C=2.0, class_weight="balanced", max_iter=1000, random_state=RANDOM_SEED), hyb, X_tr_h, X_va_h),
        ("TFIDF_LogisticRegression", LogisticRegression(C=2.0, class_weight="balanced", max_iter=1000, random_state=RANDOM_SEED), tfidf_only, X_tr_t, X_va_t),
        ("TFIDF_LinearSVM", SGDClassifier(loss="hinge", alpha=1e-4, class_weight="balanced", max_iter=1000, random_state=RANDOM_SEED), tfidf_only, X_tr_t, X_va_t),
        ("Structured_HistGradientBoosting", HistGradientBoostingClassifier(max_iter=120, max_depth=6, random_state=RANDOM_SEED), extract_website_all_structured_v5_1, X_tr_s, X_va_s),
        ("Structured_RandomForest", RandomForestClassifier(n_estimators=120, max_depth=12, class_weight="balanced", random_state=RANDOM_SEED, n_jobs=-1), extract_website_all_structured_v5_1, X_tr_s, X_va_s),
    ]

    candidates = []
    for name, clf, feat, Xtr, Xva in candidate_specs:
        t0 = time.perf_counter()
        clf.fit(Xtr, y_tr)
        tr_s = round(time.perf_counter() - t0, 4)
        classes_c = [str(c) for c in clf.classes_]
        cal_c, _ = fit_best_calibrator(clf, Xva, y_va, classes_c)
        l_va, r_va = get_raw_scores_and_probs(clf, Xva, classes_c)
        p_va = cal_c.transform_probs(l_va, r_va)

        # Tune threat threshold on validation data only (to target lowest FPR with high threat recall)
        threat_probs_va = _binary_threat_probs(p_va, classes_c)
        best_thr = 0.50
        best_val_score = (-1.0, -1.0)
        for thr in (0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80):
            pred_bin = ["threat" if tp >= thr else "legitimate" for tp in threat_probs_va]
            leg_i = [i for i, y in enumerate(y_va) if y == "legitimate"]
            thr_i = [i for i, y in enumerate(y_va) if y != "legitimate"]
            fpr_v = sum(1 for i in leg_i if pred_bin[i] != "legitimate") / max(len(leg_i), 1)
            rec_v = sum(1 for i in thr_i if pred_bin[i] != "legitimate") / max(len(thr_i), 1)
            score_tuple = (1.0 if fpr_v <= 0.005 else -fpr_v, rec_v - 2.0 * fpr_v)
            if score_tuple > best_val_score:
                best_val_score = score_tuple
                best_thr = thr

        pv = [classes_c[i] for i in np.argmax(p_va, axis=1)]
        _, _, f1v, _ = precision_recall_fscore_support(y_va, pv, average="macro", zero_division=0)
        leg_i = [i for i, y in enumerate(y_va) if y == "legitimate"]
        fpr_v = sum(1 for i in leg_i if threat_probs_va[i] >= best_thr) / max(len(leg_i), 1)

        candidates.append({
            "name": name,
            "model": clf,
            "featurizer": feat,
            "calibrator": cal_c,
            "classes": classes_c,
            "tuned_threat_threshold": best_thr,
            "train_seconds": tr_s,
            "val_metrics": {
                "accuracy": round(float(accuracy_score(y_va, pv)), 4),
                "macro_f1": round(float(f1v), 4),
                "val_fpr_at_tuned_thr": round(float(fpr_v), 4),
            },
        })

    # Prefer highest macro_f1 then lowest val_fpr
    best = max(candidates, key=lambda c: (c["val_metrics"]["macro_f1"], -c["val_metrics"]["val_fpr_at_tuned_thr"]))
    classes = best["classes"]
    calibrator = best["calibrator"]
    tuned_thr = best["tuned_threat_threshold"]

    art_path = os.path.join(ARTIFACTS_DIR, f"website_model_{MODEL_VERSION}.joblib")
    bundle = {
        "task": "website_content",
        "model_version": MODEL_VERSION,
        "model_type": best["name"],
        "classes": classes,
        "model": best["model"],
        "featurizer": best["featurizer"],
        "calibrator": calibrator,
        "tuned_threat_threshold": tuned_thr,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, art_path, compress=3)
    reg = register_artifact_version(
        task="website_content",
        version=MODEL_VERSION,
        artifact_path=art_path,
        dataset_version=DATASET_VERSION,
        preprocessing_version=PREPROCESSING_VERSION_V5_1,
        model_type=best["name"],
        training_config={
            "seed": RANDOM_SEED,
            "train": len(train_items),
            "val": len(val_items),
            "test": len(test_items),
            "tuned_threat_threshold": tuned_thr,
        },
        metrics=best["val_metrics"],
        calibration_params=calibrator.to_metadata(),
    )

    # Independent held-out test evaluation
    t0 = time.perf_counter()
    X_te = best["featurizer"](test_items)
    logits_te, raw_te = get_raw_scores_and_probs(best["model"], X_te, classes)
    probs_te = calibrator.transform_probs(logits_te, raw_te)
    lat_ms = round(((time.perf_counter() - t0) * 1000.0) / max(len(test_items), 1), 4)

    threat_probs_te = _binary_threat_probs(probs_te, classes)
    # Use tuned_thr for binary threat decision, argmax among non-legit for threat class
    preds_te = []
    for i, tp in enumerate(threat_probs_te):
        if tp < tuned_thr:
            preds_te.append("legitimate")
        else:
            non_leg_idx = [j for j, c in enumerate(classes) if c != "legitimate"]
            best_nl = max(non_leg_idx, key=lambda j: probs_te[i, j])
            preds_te.append(classes[best_nl])

    p_mac, r_mac, f1_mac, _ = precision_recall_fscore_support(y_te, preds_te, average="macro", zero_division=0)
    p_cls, r_cls, f1_cls, sup_cls = precision_recall_fscore_support(y_te, preds_te, labels=classes, zero_division=0)
    per_class = {
        c: {"precision": round(float(p_cls[i]), 4), "recall": round(float(r_cls[i]), 4), "f1": round(float(f1_cls[i]), 4), "support": int(sup_cls[i])}
        for i, c in enumerate(classes)
    }

    legit_i = [i for i, y in enumerate(y_te) if y == "legitimate"]
    threat_i = [i for i, y in enumerate(y_te) if y != "legitimate"]
    fp_cnt = sum(1 for i in legit_i if preds_te[i] != "legitimate")
    fn_cnt = sum(1 for i in threat_i if preds_te[i] == "legitimate")
    fpr = fp_cnt / max(len(legit_i), 1)
    fnr = fn_cnt / max(len(threat_i), 1)

    y_bin_te = np.array([0 if y == "legitimate" else 1 for y in y_te])
    roc_auc = round(float(roc_auc_score(y_bin_te, threat_probs_te)), 4) if len(set(y_bin_te)) > 1 else None
    pr_auc = round(float(average_precision_score(y_bin_te, threat_probs_te)), 4) if len(set(y_bin_te)) > 1 else None
    cal_metrics = compute_calibration_metrics(probs_te, y_te, classes)
    cm = confusion_matrix(y_te, preds_te, labels=classes).tolist()

    # Curated HTML+DOM subset in test
    html_idx = [i for i, x in enumerate(test_items) if x.get("is_synthetic_html")]
    html_acc = round(float(accuracy_score([y_te[i] for i in html_idx], [preds_te[i] for i in html_idx])), 4) if html_idx else None
    html_leg = [i for i in html_idx if y_te[i] == "legitimate"]
    html_fp = sum(1 for i in html_leg if preds_te[i] != "legitimate")

    # Temporal generalization check on verified_samples (reviewed_at sorted)
    timed = sorted([x for x in items if x.get("reviewed_at")], key=lambda x: str(x["reviewed_at"]))
    temporal_eval = None
    if len(timed) >= 10:
        cut = int(len(timed) * 0.7)
        future = timed[cut:]
        X_fut = best["featurizer"](future)
        l_f, r_f = get_raw_scores_and_probs(best["model"], X_fut, classes)
        p_f = calibrator.transform_probs(l_f, r_f)
        tp_f = _binary_threat_probs(p_f, classes)
        pred_f = ["legitimate" if tp < tuned_thr else "phishing" for tp in tp_f]
        y_f_bin = ["legitimate" if x["label"] == "legitimate" else "phishing" for x in future]
        temporal_eval = {
            "count": len(future),
            "earliest_reviewed_at": future[0]["reviewed_at"],
            "latest_reviewed_at": future[-1]["reviewed_at"],
            "accuracy": round(float(accuracy_score(y_f_bin, pred_f)), 4),
        }

    report = {
        "manifest": manifest,
        "candidates": [
            {
                "name": c["name"],
                "train_seconds": c["train_seconds"],
                "tuned_threat_threshold": c["tuned_threat_threshold"],
                "calibration_method": c["calibrator"].method,
                "val_metrics": c["val_metrics"],
            }
            for c in candidates
        ],
        "selected": best["name"],
        "calibration_method": calibrator.method,
        "tuned_threat_threshold": tuned_thr,
        "test_metrics": {
            "accuracy": round(float(accuracy_score(y_te, preds_te)), 4),
            "macro_precision": round(float(p_mac), 4),
            "macro_recall": round(float(r_mac), 4),
            "macro_f1": round(float(f1_mac), 4),
            "per_class": per_class,
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
            "fpr": round(float(fpr), 6),
            "fpr_wilson_95_ci": wilson_ci(fp_cnt, len(legit_i)),
            "fp_numerator": fp_cnt,
            "fp_denominator": len(legit_i),
            "fnr": round(float(fnr), 6),
            "fn_numerator": fn_cnt,
            "fn_denominator": len(threat_i),
            "latency_ms_per_sample": lat_ms,
            "model_size_mb": round(os.path.getsize(art_path) / (1024 * 1024), 4),
            "confusion_matrix": {"labels": classes, "matrix": cm},
            "calibration": cal_metrics,
        },
        "curated_html_test_subset": {
            "count": len(html_idx),
            "accuracy": html_acc,
            "legitimate_fp_numerator": html_fp,
            "legitimate_fp_denominator": len(html_leg),
        },
        "temporal_generalization": temporal_eval,
        "artifact": reg,
    }
    eval_path = os.path.join(REPORTS_DIR, "phase5_1_website_eval.json")
    with open(eval_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(
        f"[OK] Phase 5.1 ({best['name']}): test_acc={report['test_metrics']['accuracy']}, "
        f"macro_f1={report['test_metrics']['macro_f1']}, "
        f"fpr={fpr*100:.3f}% ({fp_cnt}/{len(legit_i)}), "
        f"fnr={fnr*100:.3f}% ({fn_cnt}/{len(threat_i)}), "
        f"roc_auc={roc_auc}"
    )


if __name__ == "__main__":
    run_v5_1_training()
