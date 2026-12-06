"""Phase 9.2 Evidence Fusion & Incomplete-Inspection Regression Tests."""

import os
import sys
import unittest

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from phase9.evidence_fusion import evaluate_evidence_fusion  # noqa: E402


class TestPhase92EvidenceFusion(unittest.TestCase):
    def test_paas_without_dom_inspection_is_incomplete_never_safe_or_critical(self):
        res = evaluate_evidence_fusion(
            "https://studio-portfolio.framer.website/",
            model_prob=0.10,
            model_version="url-model-v3.1.0-shadow",
            rule_evidence=[],
            threat_intel_hit=False,
            dom_inspected=False,
        )
        self.assertTrue(res["is_multi_tenant_paas"])
        self.assertEqual(res["inspection_completeness"], "incomplete")
        self.assertTrue(res["trigger_additional_inspection"])
        self.assertEqual(res["final_verdict"], "UNVERIFIED_INCOMPLETE")

    def test_legitimate_paas_with_clean_dom_is_safe(self):
        res = evaluate_evidence_fusion(
            "https://nextjs-starter-docs.vercel.app/",
            model_prob=0.05,
            model_version="url-model-v3.1.0-shadow",
            rule_evidence=[],
            threat_intel_hit=False,
            dom_inspected=True,
            dom_signals={"has_dom_login_form": False, "external_form_action": False},
        )
        self.assertEqual(res["inspection_completeness"], "complete")
        self.assertEqual(res["final_verdict"], "SAFE")

    def test_five_incomplete_phase10_cases_never_return_safe(self):
        incomplete_urls = [
            "https://example-captcha.org/",
            "https://example-cf.org/",
            "https://example-403.org/",
            "https://app-spa-shell.vercel.app/",
            "https://example-timeout.org/",
        ]
        for u in incomplete_urls:
            res = evaluate_evidence_fusion(
                u,
                model_prob=0.05,
                model_version="url-model-v3.2.0-shadow",
                rule_evidence=[],
                threat_intel_hit=False,
                dom_inspected=False,
            )
            self.assertEqual(res["inspection_completeness"], "incomplete")
            self.assertNotEqual(res["final_verdict"], "SAFE")
            self.assertEqual(res["final_verdict"], "UNVERIFIED_INCOMPLETE")

    def test_five_fn_cases_escalate_when_dom_or_threat_intel_present(self):
        res = evaluate_evidence_fusion(
            "https://www.slp.gdmaoka.com/",
            model_prob=0.3125,
            model_version="url-model-v3.1.0-shadow",
            rule_evidence=[],
            threat_intel_hit=False,
            dom_inspected=True,
            dom_signals={"has_dom_login_form": True, "external_form_action": True},
        )
        self.assertEqual(res["final_verdict"], "HIGH")
        self.assertEqual(res["final_risk_score"], 75)


if __name__ == "__main__":
    unittest.main()
