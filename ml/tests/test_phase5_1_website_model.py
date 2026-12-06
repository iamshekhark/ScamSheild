"""Automated Tests for Phase 5.1 Expanded Website Model, Leakage Controls & Hard Negatives."""

import json
import os
import sys
import unittest
import joblib
import numpy as np

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "datasets")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from calibration.calibrate import get_raw_scores_and_probs  # noqa: E402


class TestPhase51WebsiteModel(unittest.TestCase):
    def test_v5_1_splits_zero_domain_leakage_and_preserved_v5(self):
        self.assertTrue(os.path.exists(os.path.join(ML_ROOT, "artifacts/website_model_website-content-model-v1.0.0.joblib")))
        self.assertTrue(os.path.exists(os.path.join(ML_ROOT, "datasets/splits_v5/website_test.json")))

        with open(os.path.join(ML_ROOT, "datasets/splits_v5_1/website_train.json"), encoding="utf-8") as f:
            tr = json.load(f)["samples"]
        with open(os.path.join(ML_ROOT, "datasets/splits_v5_1/website_validation.json"), encoding="utf-8") as f:
            va = json.load(f)["samples"]
        with open(os.path.join(ML_ROOT, "datasets/splits_v5_1/website_test.json"), encoding="utf-8") as f:
            te = json.load(f)["samples"]

        tr_g = {x["group"] for x in tr}
        va_g = {x["group"] for x in va}
        te_g = {x["group"] for x in te}
        self.assertEqual(len(tr_g & va_g), 0)
        self.assertEqual(len(tr_g & te_g), 0)
        self.assertEqual(len(va_g & te_g), 0)
        self.assertGreaterEqual(len(te), 5000)

    def test_v5_1_shadow_mode_and_hard_negatives(self):
        with open(os.path.join(ML_ROOT, "artifacts/registry.json"), encoding="utf-8") as f:
            reg = json.load(f)
        wc_task = reg["tasks"]["website_content"]
        self.assertIsNone(wc_task["active_version"])
        v11 = wc_task["versions"]["website-content-model-v1.1.0"]
        self.assertFalse(v11["production_active"])

        bundle = joblib.load(os.path.join(ML_ROOT, "artifacts/website_model_website-content-model-v1.1.0.joblib"))
        classes = bundle["classes"]
        thr = bundle["tuned_threat_threshold"]
        leg_idx = classes.index("legitimate")

        samples = [
            # Legitimate long URL
            {"url": "https://www.amazon.in/dp/B09G9FPGTN?ref_=nav_signin&qid=1700000000&sr=8-1", "title": "Amazon.in", "body_text": "Buy now, add to cart.", "is_https": True},
            # Nested HTTPS domain + sensitive KYC form
            {"url": "https://payments.checkout.razorpay.com/v1/kyc/pan-verification", "title": "Razorpay KYC", "body_text": "Submit PAN number and OTP.", "has_password_input": True, "has_otp_input": True, "is_https": True},
            # OAuth redirect
            {"url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=https%3A%2F%2Fportal.office.com", "title": "Microsoft Sign In", "body_text": "Password, Keep me signed in.", "has_password_input": True, "redirect_count": 1, "is_https": True},
            # Scam-awareness article on IRCTC
            {"url": "https://www.irctc.co.in/nget/enquiry/alerts-fraud-awareness", "title": "IRCTC Fraud Awareness", "body_text": "Beware of lottery prize scams asking for processing fee. Never share OTP or PIN.", "is_https": True},
            # Banking login & payment gateway
            {"url": "https://netbanking.hdfcbank.com/netbanking/", "title": "HDFC NetBanking", "body_text": "Customer ID, IPIN. Never share OTP.", "has_password_input": True, "is_https": True},
            {"url": "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", "title": "Paytm Checkout", "body_text": "Debit Card Number, CVV, OTP.", "has_card_input": True, "has_otp_input": True, "is_https": True},
            # Malicious brand impersonation & advance-fee scam
            {"url": "http://amaz0n-security-verify.xyz/login", "title": "Amazon Suspended", "body_text": "Enter password, debit card, CVV and OTP immediately.", "has_password_input": True, "has_card_input": True, "has_otp_input": True, "external_form_action": True, "is_https": False},
            {"url": "https://irctc-lucky-draw-winner.club/prize", "title": "IRCTC Lucky Draw", "body_text": "You won Rs 25,00,000. Pay Rs 2,500 processing fee to release your prize.", "has_card_input": True, "external_form_action": True, "is_https": True},
        ]
        X = bundle["featurizer"](samples)
        logits, raw = get_raw_scores_and_probs(bundle["model"], X, classes)
        probs = bundle["calibrator"].transform_probs(logits, raw)
        threat_probs = 1.0 - probs[:, leg_idx]
        preds = ["legitimate" if tp < thr else "threat" for tp in threat_probs]

        for i in range(6):
            self.assertEqual(preds[i], "legitimate", f"False positive on hard negative index {i}: {samples[i]['url']}")
        for i in (6, 7):
            self.assertEqual(preds[i], "threat", f"False negative on threat index {i}: {samples[i]['url']}")


if __name__ == "__main__":
    unittest.main()
