"""Phase 9.3 Regression & Context-Aware Shared-Hosting Tests."""

import os
import sys
import unittest

import joblib

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from phase9.evidence_fusion import evaluate_evidence_fusion  # noqa: E402


class TestPhase93SharedHosting(unittest.TestCase):
    def test_v32_shadow_artifact_legitimate_and_malicious_paas(self):
        b = joblib.load(os.path.join(ML_ROOT, "artifacts", "url_model_url-model-v3.2.0-shadow.joblib"))
        self.assertFalse(b["production_active"])
        self.assertTrue(b["shadow_only"])

        legit = [
            "https://vitest-docs.vercel.app/guide/",
            "https://nuxt-content-docs.netlify.app/guide",
            "https://qwik-docs.pages.dev/docs/",
            "https://lit-dev-docs.web.app/docs/",
        ]
        probs_leg = b["calibrator"].predict_proba(b["featurizer"].transform(legit))[:, 1]
        for u, p in zip(legit, probs_leg):
            self.assertLess(p, 0.50, f"False positive on {u}: {p}")

        mal = [
            "https://chase-security-verify.vercel.app/login",
            "https://login-microsoft-365.framer.website/",
            "https://binance-wallet-unlock.github.io/connect",
            "https://hsbc-account-alert.netlify.app/verify",
            "https://wellsfargo-confirm.web.app/signin",
        ]
        probs_mal = b["calibrator"].predict_proba(b["featurizer"].transform(mal))[:, 1]
        for u, p in zip(mal, probs_mal):
            self.assertGreaterEqual(p, 0.50, f"False negative on {u}: {p}")

    def test_evidence_fusion_six_outputs_and_benign_external_oauth_form(self):
        # Verified external OAuth/SSO form without mismatch/coercion should not be blindly flagged HIGH
        res = evaluate_evidence_fusion(
            "https://sveltekit-demo.vercel.app/login",
            model_prob=0.10,
            model_version="url-model-v3.2.0-shadow",
            rule_evidence=[],
            threat_intel_hit=False,
            dom_inspected=True,
            dom_signals={
                "has_dom_login_form": True,
                "external_form_action": True,
                "unverified_external_destination": False,
                "brand_title_mismatch": False,
                "urgency_coercion": False,
            },
            website_model_prob=0.05,
            website_model_version="website-content-model-v1.2.0",
        )
        for key in (
            "url_model_prediction",
            "website_model_prediction",
            "rule_evidence",
            "threat_intel_evidence",
            "inspection_completeness",
            "final_risk_score",
        ):
            self.assertIn(key, res)
        self.assertEqual(res["final_verdict"], "SAFE")


if __name__ == "__main__":
    unittest.main()
