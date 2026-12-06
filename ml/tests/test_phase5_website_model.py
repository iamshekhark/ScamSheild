"""Automated Tests for Phase 5 Website Content Classifier & Hard-Negative Regression."""

import json
import os
import sys
import unittest
import joblib
import numpy as np

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from calibration.calibrate import get_raw_scores_and_probs  # noqa: E402
from website_model.features import extract_website_structured_features  # noqa: E402


class TestPhase5WebsiteModel(unittest.TestCase):
    def test_website_splits_zero_domain_leakage(self):
        with open(os.path.join(ML_ROOT, "datasets/splits_v5/website_train.json"), encoding="utf-8") as f:
            tr = json.load(f)["samples"]
        with open(os.path.join(ML_ROOT, "datasets/splits_v5/website_validation.json"), encoding="utf-8") as f:
            va = json.load(f)["samples"]
        with open(os.path.join(ML_ROOT, "datasets/splits_v5/website_test.json"), encoding="utf-8") as f:
            te = json.load(f)["samples"]
        tr_g = {x["group"] for x in tr}
        va_g = {x["group"] for x in va}
        te_g = {x["group"] for x in te}
        self.assertEqual(len(tr_g & va_g), 0)
        self.assertEqual(len(tr_g & te_g), 0)
        self.assertEqual(len(va_g & te_g), 0)

    def test_website_model_artifact_and_regression(self):
        art_path = os.path.join(ML_ROOT, "artifacts/website_model_website-content-model-v1.0.0.joblib")
        self.assertTrue(os.path.exists(art_path))
        bundle = joblib.load(art_path)
        self.assertEqual(bundle["task"], "website_content")
        classes = bundle["classes"]

        samples = [
            {"url": "https://www.amazon.in/", "title": "Amazon.in", "body_text": "Shop online for mobiles, books, cart, sign in.", "is_https": True},
            {"url": "https://www.irctc.co.in/", "title": "IRCTC", "body_text": "Book train ticket, convenience fee, Aadhaar verified.", "is_https": True},
            {"url": "https://secure.paytmpayments.com/", "title": "Paytm Payment Gateway", "body_text": "Debit card number, CVV, enter OTP.", "has_card_input": True, "has_otp_input": True, "is_https": True},
            {"url": "http://amaz0n-security-verify.xyz/login", "title": "Amazon Suspended", "body_text": "Enter password, debit card number, CVV and OTP immediately.", "has_password_input": True, "has_card_input": True, "has_otp_input": True, "external_form_action": True, "is_https": False},
        ]
        X = bundle["featurizer"](samples)
        logits, raw = get_raw_scores_and_probs(bundle["model"], X, classes)
        probs = bundle["calibrator"].transform_probs(logits, raw)
        preds = [classes[i] for i in np.argmax(probs, axis=1)]

        self.assertEqual(preds[0], "legitimate")
        self.assertEqual(preds[1], "legitimate")
        self.assertEqual(preds[2], "legitimate")
        self.assertIn(preds[3], ("phishing", "scam"))

    def test_website_structured_features_shape(self):
        X = extract_website_structured_features([{"title": "Test", "body_text": "Pay Rs 100 to a@ybl", "has_password_input": True}])
        self.assertEqual(X.shape, (1, 14))


if __name__ == "__main__":
    unittest.main()
