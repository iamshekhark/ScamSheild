"""Automated Unit, Security, and Model Parity Tests for Phase 5.5 Shadow Inference Bridge."""

import os
import sys
import unittest
from fastapi.testclient import TestClient

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from shadow_service.app import create_app  # noqa: E402
from shadow_service.contract import FEATURE_CONTRACT_VERSION  # noqa: E402
from website_model.shadow_pipeline import run_shadow_observation  # noqa: E402


class TestPhase55ShadowBridge(unittest.TestCase):
    def setUp(self):
        os.environ["SHADOW_BRIDGE_TOKENS"] = "test-rot-token-1,test-rot-token-2"
        self.app = create_app()
        self.client = TestClient(self.app)
        self.auth_headers = {"Authorization": "Bearer test-rot-token-2"}

    def test_health_readiness_and_auth_controls(self):
        h = self.client.get("/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.json()["status"], "ok")

        r = self.client.get("/ready")
        self.assertEqual(r.status_code, 200)
        rj = r.json()
        self.assertTrue(rj["ready"])
        self.assertFalse(rj["production_active"])
        self.assertEqual(rj["feature_contract_version"], FEATURE_CONTRACT_VERSION)
        self.assertIn("url-model-v1.0.0", rj["loaded_models"])
        self.assertIn("website-content-model-v1.1.0", rj["loaded_models"])
        self.assertIn("website-content-model-v1.2.0", rj["loaded_models"])

        # Missing / invalid auth rejected
        payload = {"inspection_id": "insp_auth1", "url": "https://www.amazon.in/"}
        self.assertEqual(self.client.post("/v1/shadow/url", json=payload).status_code, 401)
        self.assertEqual(
            self.client.post("/v1/shadow/url", json=payload, headers={"Authorization": "Bearer wrong"}).status_code,
            401,
        )

    def test_schema_validation_and_size_limit(self):
        # Extra field forbidden
        bad_extra = {"inspection_id": "insp_1", "url": "https://www.amazon.in/", "unexpected": True}
        self.assertEqual(self.client.post("/v1/shadow/url", json=bad_extra, headers=self.auth_headers).status_code, 422)

        # Non-HTTP scheme forbidden
        bad_scheme = {"inspection_id": "insp_2", "url": "file:///etc/passwd"}
        self.assertEqual(self.client.post("/v1/shadow/website", json=bad_scheme, headers=self.auth_headers).status_code, 422)

        # Unallowlisted model version forbidden
        bad_model = {"inspection_id": "insp_3", "url": "https://www.amazon.in/", "model_versions": ["evil-model-v9"]}
        self.assertEqual(self.client.post("/v1/shadow/website", json=bad_model, headers=self.auth_headers).status_code, 422)

        # Payload > 64KB rejected with 413
        oversized = {"inspection_id": "insp_4", "url": "https://www.amazon.in/", "body_text": "A" * 70000}
        self.assertEqual(self.client.post("/v1/shadow/website", json=oversized, headers=self.auth_headers).status_code, 413)

    def test_corrupted_or_missing_model_handled_gracefully(self):
        # Simulate missing/corrupted model in store
        saved = self.app.state.store.models.pop("website-content-model-v1.1.0")
        self.app.state.store.errors["website-content-model-v1.1.0"] = "Artifact SHA-256 integrity mismatch"
        try:
            res = self.client.post(
                "/v1/shadow/website",
                json={"inspection_id": "insp_deg", "url": "https://www.irctc.co.in/", "title": "IRCTC", "body_text": "Book train ticket"},
                headers=self.auth_headers,
            )
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertEqual(body["bridge_status"], "partial")
            self.assertEqual(body["predictions"]["website-content-model-v1.1.0"]["status"], "unavailable")
            self.assertEqual(body["predictions"]["website-content-model-v1.2.0"]["status"], "executed")
        finally:
            self.app.state.store.models["website-content-model-v1.1.0"] = saved
            self.app.state.store.errors.pop("website-content-model-v1.1.0", None)

    def test_exact_model_parity_offline_vs_bridge(self):
        fixtures = [
            {"url": "https://www.amazon.in/", "title": "Amazon.in", "body_text": "Shop online cart", "is_https": True},
            {"url": "https://www.irctc.co.in/nget/train-search", "title": "IRCTC", "body_text": "Book train ticket, convenience fee", "is_https": True},
            {"url": "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", "title": "Paytm Checkout", "body_text": "Card CVV OTP", "has_card_input": True, "has_otp_input": True, "is_https": True},
            {"url": "https://netbanking.hdfcbank.com/netbanking/", "title": "HDFC NetBanking", "body_text": "Customer ID password", "has_password_input": True, "is_https": True},
            {"url": "http://amaz0n-security-verify.xyz/login", "title": "Amazon Suspended", "body_text": "Enter password CVV OTP immediately", "has_password_input": True, "has_card_input": True, "has_otp_input": True, "external_form_action": True, "is_https": False},
            {"url": "https://irctc-lucky-draw-winner.club/prize", "title": "IRCTC Lucky Draw", "body_text": "You won Rs 25,00,000. Pay Rs 2,500 fee.", "has_card_input": True, "external_form_action": True, "is_https": True},
            {"url": "https://paytrn-refund-desk.icu/claim", "title": "Paytm Refund", "body_text": "Enter UPI PIN via paytm-refund@ybl", "has_otp_input": True, "has_upi_id": True, "external_form_action": True, "is_https": True},
            {"url": "http://quick-support-update.click/download", "title": "Critical Update", "body_text": "Device infected download AnyDesk APK", "has_suspicious_download": True, "is_https": False},
            {"url": "https://github.com/login", "title": "GitHub", "body_text": "Username password 2FA", "has_password_input": True, "is_https": True},
            {"url": "https://administracionelectronica.gob.es/", "title": "", "body_text": "", "is_https": True},
        ]

        diffs = []
        for idx, fx in enumerate(fixtures):
            offline = run_shadow_observation({**fx, "inspection_id": f"parity_{idx}"})
            res = self.client.post(
                "/v1/shadow/website",
                json={"inspection_id": f"parity_{idx}", **fx},
                headers=self.auth_headers,
            )
            self.assertEqual(res.status_code, 200)
            bridge = res.json()["predictions"]

            for model_key, off_key in [
                ("url-model-v1.0.0", "url_model_output"),
                ("website-content-model-v1.1.0", "website_v1_1_output"),
                ("website-content-model-v1.2.0", "website_v1_2_output"),
            ]:
                self.assertEqual(bridge[model_key]["status"], "executed")
                self.assertFalse(bridge[model_key]["production_active"])
                self.assertEqual(bridge[model_key]["predicted_label"], offline[off_key]["predicted_label"])
                diff = abs(bridge[model_key]["calibrated_probability"] - offline[off_key]["calibrated_probability"])
                diffs.append(diff)
                self.assertLessEqual(diff, 1e-4)

        self.assertEqual(len(diffs), len(fixtures) * 3)


if __name__ == "__main__":
    unittest.main()
