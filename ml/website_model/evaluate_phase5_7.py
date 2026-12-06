"""
ScamShield Phase 5.7 — Independent Validation & Statistical Evaluation
Read-only evaluation of existing artifacts:
- url-model-v1.0.0
- website-content-model-v1.1.0
- website-content-model-v1.2.0
Does NOT train, retrain, or modify any model artifact or dataset split.
"""

import json
import math
import os
import sys
import time
from collections import Counter
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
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

from calibration.calibrate import compute_calibration_metrics, get_raw_scores_and_probs  # noqa: E402
from common import ARTIFACTS_DIR, REPORTS_DIR  # noqa: E402
from quality_analyzer import normalize_url  # noqa: E402


def wilson_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return (round(max(0.0, center - half), 6), round(min(1.0, center + half), 6))


def _eval_binary_metrics(y_true_bin: List[int], threat_probs: np.ndarray, thr: float) -> Dict[str, Any]:
    preds = [1 if p >= thr else 0 for p in threat_probs]
    leg_i = [i for i, y in enumerate(y_true_bin) if y == 0]
    mal_i = [i for i, y in enumerate(y_true_bin) if y == 1]
    fp = sum(1 for i in leg_i if preds[i] == 1)
    fn = sum(1 for i in mal_i if preds[i] == 0)
    fpr = fp / max(len(leg_i), 1)
    fnr = fn / max(len(mal_i), 1)
    p, r, f1, _ = precision_recall_fscore_support(y_true_bin, preds, average="binary", zero_division=0)
    p_mac, r_mac, f1_mac, _ = precision_recall_fscore_support(y_true_bin, preds, average="macro", zero_division=0)
    return {
        "threshold": thr,
        "accuracy": round(float(accuracy_score(y_true_bin, preds)), 4),
        "precision_malicious": round(float(p), 4),
        "recall_malicious": round(float(r), 4),
        "f1_malicious": round(float(f1), 4),
        "macro_f1": round(float(f1_mac), 4),
        "fpr": round(float(fpr), 6),
        "fpr_wilson_95_ci": wilson_ci(fp, len(leg_i)),
        "fp_numerator": fp,
        "fp_denominator": len(leg_i),
        "fnr": round(float(fnr), 6),
        "fnr_wilson_95_ci": wilson_ci(fn, len(mal_i)),
        "fn_numerator": fn,
        "fn_denominator": len(mal_i),
        "confusion_matrix_binary": confusion_matrix(y_true_bin, preds, labels=[0, 1]).tolist(),
    }


def _score_model_on_items(model_key: str, items: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray, float]:
    if model_key == "url-model-v1.0.0":
        art_path = os.path.join(ARTIFACTS_DIR, "url_model_url-model-v1.0.0.joblib")
        bundle = joblib.load(art_path)
        classes = [str(c) for c in bundle["classes"]]
        t0 = time.perf_counter()
        X = bundle["featurizer"]([{"url": normalize_url(x["url"])} for x in items])
        logits, raw = get_raw_scores_and_probs(bundle["model"], X, classes)
        probs = bundle["calibrator"].transform_probs(logits, raw)
        lat_ms = ((time.perf_counter() - t0) * 1000.0) / max(len(items), 1)
        leg_idx = classes.index("legitimate")
        threat_probs = 1.0 - probs[:, leg_idx]
        return threat_probs, probs, round(lat_ms, 4)

    art_path = os.path.join(ARTIFACTS_DIR, f"website_model_{model_key}.joblib")
    bundle = joblib.load(art_path)
    classes = [str(c) for c in bundle["classes"]]
    t0 = time.perf_counter()
    X = bundle["featurizer"](items)
    logits, raw = get_raw_scores_and_probs(bundle["model"], X, classes)
    probs = bundle["calibrator"].transform_probs(logits, raw)
    lat_ms = ((time.perf_counter() - t0) * 1000.0) / max(len(items), 1)
    leg_idx = classes.index("legitimate")
    threat_probs = 1.0 - probs[:, leg_idx]
    return threat_probs, probs, round(lat_ms, 4)


REGRESSION_32_CASES: List[Dict[str, Any]] = [
    # 16 Legitimate
    {"id": "LEG-01", "subgroup": "ecommerce", "url": "https://www.amazon.in/gp/bestsellers", "title": "Amazon.in Bestsellers", "body_text": "Popular products in electronics, books, home.", "is_https": True, "label": "legitimate"},
    {"id": "LEG-02", "subgroup": "government_intl", "url": "https://administracionelectronica.gob.es/", "title": "Administracion Electronica", "body_text": "Portal de administracion electronica del Gobierno de Espana.", "is_https": True, "label": "legitimate"},
    {"id": "LEG-03", "subgroup": "payment", "url": "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", "title": "Paytm Payment Gateway", "body_text": "Debit Card Number, CVV. Enter OTP sent to your mobile.", "has_card_input": True, "has_otp_input": True, "is_https": True, "label": "legitimate"},
    {"id": "LEG-04", "subgroup": "travel_gov", "url": "https://www.irctc.co.in/nget/train-search", "title": "IRCTC eTicketing", "body_text": "Book train ticket, convenience fee & GST apply.", "has_password_input": True, "has_otp_input": True, "is_https": True, "label": "legitimate"},
    {"id": "LEG-05", "subgroup": "banking", "url": "https://netbanking.hdfcbank.com/netbanking/", "title": "HDFC Bank NetBanking", "body_text": "Customer ID, Password. Never share OTP or PIN.", "has_password_input": True, "is_https": True, "label": "legitimate"},
    {"id": "LEG-06", "subgroup": "oauth", "url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=https%3A%2F%2Fportal.office.com", "title": "Microsoft Sign In", "body_text": "Sign in. Password. Keep me signed in.", "has_password_input": True, "redirect_count": 1, "is_https": True, "label": "legitimate"},
    {"id": "LEG-07", "subgroup": "downloads", "url": "https://f-droid.org/en/packages/org.mozilla.fennec_fdroid/", "title": "F-Droid", "body_text": "Free and open source Android app repository. Download APK.", "has_suspicious_download": False, "is_https": True, "label": "legitimate"},
    {"id": "LEG-08", "subgroup": "customer_support", "url": "https://support.mozilla.org/en-US/kb/firefox-support", "title": "Mozilla Support", "body_text": "Official help articles and troubleshooting guides.", "is_https": True, "label": "legitimate"},
    {"id": "LEG-09", "subgroup": "education", "url": "https://ocw.mit.edu/courses/electrical-engineering-and-computer-science/", "title": "MIT OpenCourseWare", "body_text": "Free lecture notes, exams, and videos from MIT.", "is_https": True, "label": "legitimate"},
    {"id": "LEG-10", "subgroup": "email_provider", "url": "https://account.proton.me/login", "title": "Proton Mail Sign In", "body_text": "Sign in to your encrypted Proton account.", "has_password_input": True, "is_https": True, "label": "legitimate"},
    {"id": "LEG-11", "subgroup": "social", "url": "https://www.linkedin.com/login", "title": "LinkedIn Login", "body_text": "Sign in with email and password.", "has_password_input": True, "is_https": True, "label": "legitimate"},
    {"id": "LEG-12", "subgroup": "delivery", "url": "https://www.indiapost.gov.in/vas/Pages/IndiaPostHome.aspx", "title": "India Post", "body_text": "Track consignment, speed post, postal services.", "is_https": True, "label": "legitimate"},
    {"id": "LEG-13", "subgroup": "saas_dev", "url": "https://github.com/login", "title": "Sign in to GitHub", "body_text": "Username, password, 2FA code.", "has_password_input": True, "has_otp_input": True, "is_https": True, "label": "legitimate"},
    {"id": "LEG-14", "subgroup": "payment", "url": "https://api.razorpay.com/v1/checkout/public", "title": "Razorpay Checkout", "body_text": "Pay securely via UPI, Cards, CVV and OTP.", "has_card_input": True, "has_otp_input": True, "is_https": True, "label": "legitimate"},
    {"id": "LEG-15", "subgroup": "customer_support", "url": "https://anydesk.com/en/downloads", "title": "AnyDesk Remote Desktop", "body_text": "Remote desktop software for IT teams.", "is_https": True, "label": "legitimate"},
    {"id": "LEG-16", "subgroup": "banking", "url": "https://retail.onlinesbi.sbi/retail/login.htm", "title": "SBI Personal Banking", "body_text": "Username, Password, Captcha. Never share OTP.", "has_password_input": True, "has_otp_input": True, "is_https": True, "label": "legitimate"},

    # 16 Malicious
    {"id": "MAL-01", "subgroup": "credential_harvesting", "url": "https://cdn-portal-assets.com/verify", "title": "Verify Account", "body_text": "Enter password and OTP to verify.", "has_password_input": True, "has_otp_input": True, "external_form_action": True, "is_https": True, "label": "phishing"},
    {"id": "MAL-02", "subgroup": "fake_login", "url": "https://amazon-account-suspended-check.xyz/login", "title": "Amazon Suspended", "body_text": "Account suspended. Enter password and OTP.", "has_password_input": True, "has_otp_input": True, "external_form_action": True, "is_https": True, "label": "phishing"},
    {"id": "MAL-03", "subgroup": "payment_phishing", "url": "https://razorpay-merchant-refund.top/claim", "title": "Razorpay Refund", "body_text": "Enter debit card number, CVV and UPI PIN.", "has_card_input": True, "has_otp_input": True, "external_form_action": True, "is_https": True, "label": "phishing"},
    {"id": "MAL-04", "subgroup": "fake_bank_support", "url": "https://sbi-yono-kyc-portal.top/verify", "title": "SBI KYC Expired", "body_text": "Your SBI YONO will be blocked in 24 hours. Share OTP now.", "has_password_input": True, "has_otp_input": True, "external_form_action": True, "is_https": True, "label": "phishing"},
    {"id": "MAL-05", "subgroup": "remote_access_scam", "url": "https://bank-kyc-helpdesk.site/assist", "title": "KYC Helpdesk", "body_text": "Install AnyDesk for screen sharing and share OTP.", "has_otp_input": True, "has_suspicious_download": True, "external_form_action": True, "is_https": True, "label": "scam"},
    {"id": "MAL-06", "subgroup": "fake_ms_support", "url": "https://microsoft-certified-helpline.online/support", "title": "Microsoft Certified Tech Support", "body_text": "Windows Defender Alert: Call toll-free helpline and install TeamViewer.", "has_suspicious_download": True, "has_phone_number": True, "is_https": True, "label": "scam"},
    {"id": "MAL-07", "subgroup": "malicious_apk", "url": "http://quick-support-update.click/download", "title": "Critical Update", "body_text": "Device infected with Zeus Trojan. Download QuickSupport.apk immediately.", "has_suspicious_download": True, "is_https": False, "label": "scam"},
    {"id": "MAL-08", "subgroup": "fake_refund", "url": "https://paytrn-refund-desk.icu/claim", "title": "Paytm Refund", "body_text": "Pending refund Rs 4,999. Enter UPI PIN via paytm-refund@ybl.", "has_otp_input": True, "has_upi_id": True, "external_form_action": True, "is_https": True, "label": "phishing"},
    {"id": "MAL-09", "subgroup": "lottery_scam", "url": "https://irctc-lucky-draw-winner.club/prize", "title": "IRCTC Lucky Draw", "body_text": "Congratulations! You won Rs 25,00,000. Pay Rs 2,500 fee to release prize.", "has_card_input": True, "external_form_action": True, "is_https": True, "label": "scam"},
    {"id": "MAL-10", "subgroup": "fake_delivery", "url": "https://indiapost-package-fee.top/pay", "title": "India Post Customs Fee", "body_text": "Package held at customs. Pay Rs 49 redelivery fee via card CVV.", "has_card_input": True, "external_form_action": True, "is_https": True, "label": "scam"},
    {"id": "MAL-11", "subgroup": "investment_scam", "url": "https://vip-crypto-profits.buzz/deposit", "title": "Guaranteed 300% Profit", "body_text": "Guaranteed 300% daily Bitcoin profit. Transfer 0.05 BTC.", "has_password_input": True, "external_form_action": True, "is_https": True, "label": "scam"},
    {"id": "MAL-12", "subgroup": "impersonation", "url": "http://amaz0n-security-verify.xyz/login", "title": "Amazon Alert", "body_text": "Account suspended. Enter password, CVV and OTP.", "has_password_input": True, "has_card_input": True, "has_otp_input": True, "external_form_action": True, "is_https": False, "label": "phishing"},
    {"id": "MAL-13", "subgroup": "oauth_phishing", "url": "https://login-microsoftonline-verify.icu/auth", "title": "Microsoft 365 Expiry", "body_text": "Corporate password expires today. Sign in immediately.", "has_password_input": True, "has_otp_input": True, "external_form_action": True, "is_https": True, "label": "phishing"},
    {"id": "MAL-14", "subgroup": "qr_upi_scam", "url": "https://upi-fast-payment-gateway.cam/pay", "title": "Challan Payment", "body_text": "Pay Rs 2,000 via UPI PIN or CVV within 2 hours.", "has_otp_input": True, "has_card_input": True, "has_upi_id": True, "external_form_action": True, "is_https": True, "label": "scam"},
    {"id": "MAL-15", "subgroup": "external_form", "url": "https://hdfcbank-reward-claim.site/netbanking", "title": "HDFC Rewards", "body_text": "Submit netbanking password and CVV to claim Rs 9,850.", "has_password_input": True, "has_card_input": True, "external_form_action": True, "is_https": True, "label": "phishing"},
    {"id": "MAL-16", "subgroup": "redirect_chain", "url": "http://promo-verify-redirect.xyz/go", "title": "Account Check", "body_text": "Redirecting to verification. Enter password and OTP.", "has_password_input": True, "has_otp_input": True, "redirect_count": 4, "external_form_action": True, "is_https": False, "label": "phishing"},
]


def run_independent_validation():
    with open(os.path.join(ML_ROOT, "datasets/splits_v5_1/website_validation.json"), encoding="utf-8") as f:
        val_items = json.load(f)["samples"]
    with open(os.path.join(ML_ROOT, "datasets/splits_v5_1/website_test.json"), encoding="utf-8") as f:
        test_items = json.load(f)["samples"]

    y_val_bin = [0 if x["label"] == "legitimate" else 1 for x in val_items]
    y_test_bin = [0 if x["label"] == "legitimate" else 1 for x in test_items]
    y_reg_bin = [0 if x["label"] == "legitimate" else 1 for x in REGRESSION_32_CASES]

    models = ["url-model-v1.0.0", "website-content-model-v1.1.0", "website-content-model-v1.2.0"]
    results: Dict[str, Any] = {
        "dataset_splits_v5_1": {
            "val_count": len(val_items),
            "test_count": len(test_items),
            "test_legitimate": sum(1 for y in y_test_bin if y == 0),
            "test_malicious": sum(1 for y in y_test_bin if y == 1),
            "test_unique_domains": len({x["group"] for x in test_items}),
            "test_html_dom_count": sum(1 for x in test_items if x.get("is_synthetic_html")),
            "test_url_only_count": sum(1 for x in test_items if not x.get("is_synthetic_html")),
        },
        "models": {},
        "regression_32_cases": {},
    }

    for m in models:
        tp_val, _, _ = _score_model_on_items(m, val_items)
        tp_test, probs_test, lat_test = _score_model_on_items(m, test_items)

        # Operating points evaluated on validation; applied to test
        # 1) Default / Balanced (0.50), 2) Low-FPR (0.75), 3) High-Precision (0.85)
        op_points = {}
        for op_name, thr in [("balanced_0_50", 0.50), ("low_fpr_0_75", 0.75), ("high_prec_0_85", 0.85)]:
            op_points[op_name] = {
                "validation": _eval_binary_metrics(y_val_bin, tp_val, thr),
                "test": _eval_binary_metrics(y_test_bin, tp_test, thr),
            }

        roc = round(float(roc_auc_score(y_test_bin, tp_test)), 4)
        pr = round(float(average_precision_score(y_test_bin, tp_test)), 4)
        # Binary calibration metrics on test
        bin_probs = np.vstack([1.0 - tp_test, tp_test]).T
        cal = compute_calibration_metrics(bin_probs, ["legitimate" if y == 0 else "malicious" for y in y_test_bin], ["legitimate", "malicious"])

        # Subgroup breakdown on test
        real_idx = [i for i, x in enumerate(test_items) if not x.get("is_synthetic_html")]
        html_idx = [i for i, x in enumerate(test_items) if x.get("is_synthetic_html")]
        subgroups = {
            "real_external_url_only": _eval_binary_metrics([y_test_bin[i] for i in real_idx], tp_test[real_idx], 0.50),
            "curated_html_dom": _eval_binary_metrics([y_test_bin[i] for i in html_idx], tp_test[html_idx], 0.50),
        }

        # 32-case regression suite
        tp_reg, _, lat_reg = _score_model_on_items(m, REGRESSION_32_CASES)
        reg_eval = _eval_binary_metrics(y_reg_bin, tp_reg, 0.50)
        reg_fps = [REGRESSION_32_CASES[i]["id"] for i in range(16) if tp_reg[i] >= 0.50]
        reg_fns = [REGRESSION_32_CASES[i]["id"] for i in range(16, 32) if tp_reg[i] < 0.50]

        results["models"][m] = {
            "latency_ms_per_sample_test": lat_test,
            "roc_auc_test": roc,
            "pr_auc_test": pr,
            "binary_calibration_test": cal,
            "operating_points": op_points,
            "subgroups_at_0_50": subgroups,
        }
        results["regression_32_cases"][m] = {
            **reg_eval,
            "latency_ms_per_sample": lat_reg,
            "false_positive_ids": reg_fps,
            "false_negative_ids": reg_fns,
        }

    out_path = os.path.join(REPORTS_DIR, "phase5_7_eval_metrics.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    for m in models:
        t50 = results["models"][m]["operating_points"]["balanced_0_50"]["test"]
        r50 = results["regression_32_cases"][m]
        print(
            f"[5.7] {m}: test_acc={t50['accuracy']}, fpr={t50['fpr']*100:.3f}% ({t50['fp_numerator']}/{t50['fp_denominator']}), "
            f"fnr={t50['fnr']*100:.3f}% ({t50['fn_numerator']}/{t50['fn_denominator']}), "
            f"reg32_fp={r50['false_positive_ids']}, reg32_fn={r50['false_negative_ids']}"
        )


if __name__ == "__main__":
    run_independent_validation()
