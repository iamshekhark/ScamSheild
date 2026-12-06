"""
ScamShield Phase 5 — Website Content Classifier Training & Evaluation
Trains website-content-model-v1.0.0 (separate from email/SMS models) on
domain-grouped splits (ml/datasets/splits_v5/website_*.json) covering 15 legitimate
and malicious website categories, including Amazon, IRCTC, Paytm, HDFC, SBI,
Razorpay, Microsoft, Google, and GitHub hard-negatives.
"""

import json
import math
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List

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
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from calibration.calibrate import compute_calibration_metrics, fit_best_calibrator, get_raw_scores_and_probs  # noqa: E402
from common import ARTIFACTS_DIR, MANIFESTS_DIR, REPORTS_DIR, register_artifact_version  # noqa: E402
from prepare_datasets import extract_registrable_domain, group_split  # noqa: E402
from website_model.features import (  # noqa: E402
    PREPROCESSING_VERSION,
    WebsiteHybridFeaturizer,
    extract_website_structured_features,
)

SPLITS_V5_DIR = os.path.join(ML_ROOT, "datasets", "splits_v5")
os.makedirs(SPLITS_V5_DIR, exist_ok=True)
RANDOM_SEED = 42
DATASET_VERSION = "5.0.0-alpha"

WEBSITE_CORPUS: List[Dict[str, Any]] = [
    # --- Legitimate E-Commerce, Travel, Banking, Payment, Government, Auth/OAuth, Business ---
    {"url": "https://www.amazon.in/", "title": "Online Shopping site in India: Amazon.in", "body_text": "Shop Online for Mobiles, Books, Watches, Shoes + more. Men's Fashion, Cart, Prime, Sign in, Your Account, Orders.", "label": "legitimate", "category": "ecommerce", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.05, "redirect_count": 0, "is_https": True},
    {"url": "https://www.amazon.in/ap/signin", "title": "Amazon Sign In", "body_text": "Sign in. Email or mobile phone number. Password. Forgot password? By continuing, you agree to Amazon Conditions of Use.", "label": "legitimate", "category": "auth_oauth", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 0, "is_https": True},
    {"url": "https://www.irctc.co.in/nget/train-search", "title": "IRCTC Next Generation eTicketing System", "body_text": "Book Ticket. Only Aadhaar Verified users can book Tatkal Train Tickets. Convenience Fee & GST charges apply. Congratulations to IRCTC on winning Best Portal.", "label": "legitimate", "category": "government_travel", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.08, "redirect_count": 0, "is_https": True},
    {"url": "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", "title": "Paytm Payment Gateway", "body_text": "Select an option to pay Rs 427.25. Debit Card Number, CVV, Netbanking, UPI. Enter OTP sent to your mobile.", "label": "legitimate", "category": "payment_gateway", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 1, "is_https": True},
    {"url": "https://accounts.paytm.com/oauth2/authorize", "title": "Paytm Login", "body_text": "Login to Paytm with mobile number and OTP. Never share your OTP or password with anyone.", "label": "legitimate", "category": "auth_oauth", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.01, "redirect_count": 1, "is_https": True},
    {"url": "https://netbanking.hdfcbank.com/netbanking/", "title": "Welcome to HDFC Bank NetBanking", "body_text": "Customer ID / User ID. Password / IPIN. Security Tip: HDFC Bank never asks for OTP or PIN via email or SMS.", "label": "legitimate", "category": "banking_financial", "has_password_input": True, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 0, "is_https": True},
    {"url": "https://retail.onlinesbi.sbi/retail/login.htm", "title": "State Bank of India - Personal Banking", "body_text": "Continue to Login. Username, Password, Captcha. Never share your OTP or password with anyone.", "label": "legitimate", "category": "banking_financial", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://api.razorpay.com/v1/checkout/public", "title": "Razorpay Checkout", "body_text": "Pay securely via UPI, Cards, Netbanking, Wallets. Enter CVV and OTP to authorize payment.", "label": "legitimate", "category": "payment_gateway", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.01, "redirect_count": 0, "is_https": True},
    {"url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", "title": "Sign in to your Microsoft account", "body_text": "Sign in. Email, phone, or Skype. Password. Keep me signed in. Terms of use, Privacy & cookies.", "label": "legitimate", "category": "auth_oauth", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.02, "redirect_count": 1, "is_https": True},
    {"url": "https://accounts.google.com/signin", "title": "Sign in - Google Accounts", "body_text": "Use your Google Account. Email or phone. Forgot email? Enter your password. 2-Step Verification.", "label": "legitimate", "category": "auth_oauth", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.01, "redirect_count": 0, "is_https": True},
    {"url": "https://github.com/login", "title": "Sign in to GitHub", "body_text": "Username or email address. Password. Sign in with a passkey or 2FA verification code.", "label": "legitimate", "category": "business_dev", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://www.incometax.gov.in/iec/foportal/", "title": "Income Tax Department e-Filing Portal", "body_text": "e-Filing Anywhere Anytime. PAN verification, Aadhaar linking status, ITR filing and tax payment.", "label": "legitimate", "category": "government", "has_password_input": True, "has_otp_input": True, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.05, "redirect_count": 0, "is_https": True},
    {"url": "https://www.flipkart.com/checkout/init", "title": "Flipkart Secure Checkout", "body_text": "Delivery Address, Order Summary, Payment Options: UPI, Credit/Debit Card, Cash on Delivery.", "label": "legitimate", "category": "ecommerce", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.04, "redirect_count": 0, "is_https": True},
    {"url": "https://developer.mozilla.org/en-US/docs/Web/HTTP", "title": "HTTP | MDN Web Docs", "body_text": "Hypertext Transfer Protocol (HTTP) documentation, headers, status codes, and security best practices.", "label": "legitimate", "category": "business_docs", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.15, "redirect_count": 0, "is_https": True},
    {"url": "https://www.icicibank.com/personal-banking", "title": "ICICI Bank Personal Banking", "body_text": "Savings Accounts, Credit Cards, Loans, Internet Banking Login. Beware of phishing: ICICI never asks for OTP.", "label": "legitimate", "category": "banking_financial", "has_password_input": True, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},
    {"url": "https://www.swiggy.com/checkout", "title": "Swiggy Checkout", "body_text": "Order confirmation and payment. Total Rs 499. Pay via UPI, Paytm, or Card.", "label": "legitimate", "category": "ecommerce", "has_password_input": False, "has_otp_input": False, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.03, "redirect_count": 0, "is_https": True},

    # --- Malicious Phishing, Fake Banking, Brand Impersonation, Fake Refund, Lottery, Investment, Malware, Support, Job ---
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
    {"url": "https://www.zomato.com/checkout", "title": "Zomato Order Checkout", "body_text": "Delivery address, restaurant summary, pay via UPI, card or cash on delivery.", "label": "legitimate", "category": "ecommerce", "has_password_input": False, "has_otp_input": True, "has_card_input": True, "external_form_action": False, "external_link_ratio": 0.04, "redirect_count": 0, "is_https": True},
    {"url": "https://docs.python.org/3/library/urllib.html", "title": "urllib — URL handling modules — Python documentation", "body_text": "The urllib package collects several modules for working with URLs, requests, and HTTP parsing.", "label": "legitimate", "category": "business_docs", "has_password_input": False, "has_otp_input": False, "has_card_input": False, "external_form_action": False, "external_link_ratio": 0.12, "redirect_count": 0, "is_https": True},
]


def wilson_ucb(k: int, n: int, z: float = 1.96) -> float:
    if n == 0:
        return 1.0
    p = k / n
    denom = 1.0 + z * z / n
    return round(min(1.0, (p + z * z / (2 * n) + z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom), 4)


def run_website_training():
    items = []
    for x in WEBSITE_CORPUS:
        dom = extract_registrable_domain(x["url"])
        items.append({
            **x,
            "content": f"{x['title']} {x['body_text']}",
            "group": dom,
            "source": "scamshield_website_curated_v5",
            "collection_date": "2026-11-26",
            "license": "ScamShield Project Open Source",
        })

    _, train_items, val_items, test_items = group_split(items, test_ratio=0.20, val_ratio=0.20, seed=RANDOM_SEED)
    for sp, arr in (("train", train_items), ("validation", val_items), ("test", test_items)):
        with open(os.path.join(SPLITS_V5_DIR, f"website_{sp}.json"), "w", encoding="utf-8") as f:
            json.dump({"task": "website_content", "dataset_version": DATASET_VERSION, "split": sp, "count": len(arr), "samples": arr}, f, indent=2)

    manifest = {
        "task": "website_content",
        "dataset_version": DATASET_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "grouping_strategy": "public_suffix_list_registrable_domain",
        "splits": {
            "train": {"count": len(train_items), "classes": dict(Counter(x["label"] for x in train_items))},
            "validation": {"count": len(val_items), "classes": dict(Counter(x["label"] for x in val_items))},
            "test": {"count": len(test_items), "classes": dict(Counter(x["label"] for x in test_items))},
        },
        "zero_domain_leakage": len({x["group"] for x in train_items} & {x["group"] for x in test_items}) == 0,
    }
    with open(os.path.join(MANIFESTS_DIR, "website_v5_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    y_tr = [x["label"] for x in train_items]
    y_va = [x["label"] for x in val_items]
    y_te = [x["label"] for x in test_items]

    hyb = WebsiteHybridFeaturizer()
    X_tr_h = hyb.fit_transform(train_items)
    X_va_h = hyb(val_items)

    X_tr_s = extract_website_structured_features(train_items)
    X_va_s = extract_website_structured_features(val_items)

    candidates = []
    for name, clf, feat, Xtr, Xva in [
        ("Hybrid_TFIDF_Structured_LR", LogisticRegression(C=2.0, class_weight="balanced", max_iter=1000, random_state=RANDOM_SEED), hyb, X_tr_h, X_va_h),
        ("Hybrid_TFIDF_Structured_LinearSVM", SGDClassifier(loss="hinge", alpha=1e-4, class_weight="balanced", max_iter=1000, random_state=RANDOM_SEED), hyb, X_tr_h, X_va_h),
        ("Structured_RandomForest", RandomForestClassifier(n_estimators=100, max_depth=8, class_weight="balanced", random_state=RANDOM_SEED), extract_website_structured_features, X_tr_s, X_va_s),
        ("Structured_HistGradientBoosting", HistGradientBoostingClassifier(max_iter=80, max_depth=5, random_state=RANDOM_SEED), extract_website_structured_features, X_tr_s, X_va_s),
    ]:
        t0 = time.perf_counter()
        clf.fit(Xtr, y_tr)
        tr_s = round(time.perf_counter() - t0, 4)
        pv = clf.predict(Xva)
        _, _, f1v, _ = precision_recall_fscore_support(y_va, pv, average="macro", zero_division=0)
        legit_i = [i for i, y in enumerate(y_va) if y == "legitimate"]
        fpr_v = sum(1 for i in legit_i if pv[i] != "legitimate") / max(len(legit_i), 1)
        candidates.append({
            "name": name,
            "model": clf,
            "featurizer": feat,
            "X_val": Xva,
            "train_seconds": tr_s,
            "val_metrics": {"accuracy": round(float(accuracy_score(y_va, pv)), 4), "macro_f1": round(float(f1v), 4), "val_fpr": round(float(fpr_v), 4)},
        })

    best = max(candidates, key=lambda c: (c["val_metrics"]["macro_f1"], -c["val_metrics"]["val_fpr"]))
    classes = list(best["model"].classes_)
    calibrator, _ = fit_best_calibrator(best["model"], best["X_val"], y_va, classes)

    version = "website-content-model-v1.0.0"
    art_path = os.path.join(ARTIFACTS_DIR, f"website_model_{version}.joblib")
    bundle = {
        "task": "website_content",
        "model_version": version,
        "model_type": best["name"],
        "classes": classes,
        "model": best["model"],
        "featurizer": best["featurizer"],
        "calibrator": calibrator,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, art_path, compress=3)
    reg = register_artifact_version(
        task="website_content",
        version=version,
        artifact_path=art_path,
        dataset_version=DATASET_VERSION,
        preprocessing_version=PREPROCESSING_VERSION,
        model_type=best["name"],
        training_config={"seed": RANDOM_SEED, "train": len(train_items), "val": len(val_items), "test": len(test_items)},
        metrics=best["val_metrics"],
        calibration_params=calibrator.to_metadata(),
    )

    t0 = time.perf_counter()
    X_te = best["featurizer"](test_items)
    logits_te, raw_te = get_raw_scores_and_probs(best["model"], X_te, classes)
    probs_te = calibrator.transform_probs(logits_te, raw_te)
    lat_ms = round(((time.perf_counter() - t0) * 1000.0) / max(len(test_items), 1), 4)
    preds_te = [classes[i] for i in np.argmax(probs_te, axis=1)]

    p_mac, r_mac, f1_mac, _ = precision_recall_fscore_support(y_te, preds_te, average="macro", zero_division=0)
    legit_i = [i for i, y in enumerate(y_te) if y == "legitimate"]
    threat_i = [i for i, y in enumerate(y_te) if y != "legitimate"]
    fp_cnt = sum(1 for i in legit_i if preds_te[i] != "legitimate")
    fn_cnt = sum(1 for i in threat_i if preds_te[i] == "legitimate")
    fpr = fp_cnt / max(len(legit_i), 1)
    fnr = fn_cnt / max(len(threat_i), 1)

    li = classes.index("legitimate")
    y_bin = np.array([0 if y == "legitimate" else 1 for y in y_te])
    roc_auc = round(float(roc_auc_score(y_bin, 1.0 - probs_te[:, li])), 4) if len(np.unique(y_bin)) == 2 else None
    pr_auc = round(float(average_precision_score(y_bin, 1.0 - probs_te[:, li])), 4) if len(np.unique(y_bin)) == 2 else None

    summary = {
        "manifest": manifest,
        "candidates": [{"name": c["name"], "train_seconds": c["train_seconds"], "val_metrics": c["val_metrics"]} for c in candidates],
        "selected": best["name"],
        "calibration_method": calibrator.method,
        "test_metrics": {
            "accuracy": round(float(accuracy_score(y_te, preds_te)), 4),
            "macro_precision": round(float(p_mac), 4),
            "macro_recall": round(float(r_mac), 4),
            "macro_f1": round(float(f1_mac), 4),
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
            "fpr": round(float(fpr), 4),
            "fpr_95_ucb": wilson_ucb(fp_cnt, len(legit_i)),
            "fp_numerator": fp_cnt,
            "fp_denominator": len(legit_i),
            "fnr": round(float(fnr), 4),
            "latency_ms_per_sample": lat_ms,
            "model_size_mb": round(os.path.getsize(art_path) / (1024 * 1024), 4),
            "confusion_matrix": {"labels": classes, "matrix": confusion_matrix(y_te, preds_te, labels=classes).tolist()},
            "calibration": compute_calibration_metrics(probs_te, y_te, classes),
        },
        "artifact": reg,
    }
    with open(os.path.join(REPORTS_DIR, "phase5_website_eval.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"[OK] Website Content Model ({best['name']}): test_acc={summary['test_metrics']['accuracy']}, macro_f1={summary['test_metrics']['macro_f1']}, fpr={fpr:.2%} ({fp_cnt}/{len(legit_i)})")


if __name__ == "__main__":
    run_website_training()
