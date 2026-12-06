"""Automated Tests for Phase 5.8 Statistical Evidence, Domain Grouping & Provenance Separation."""

import os
import sys
import unittest

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from website_model.shadow_pipeline import (  # noqa: E402
    compute_statistical_evidence_summary,
    run_shadow_observation,
    submit_human_review,
)


class TestPhase58Evidence(unittest.TestCase):
    def test_domain_grouping_provenance_and_3000_checkpoint(self):
        obs1 = run_shadow_observation({
            "url": "https://www.irctc.co.in/nget/train-search",
            "title": "IRCTC",
            "body_text": "Book train ticket",
            "inspection_completeness": "complete",
            "source": "controlled_staging",
        })
        # Second page on same registrable domain must not inflate domain count
        obs2 = run_shadow_observation({
            "url": "https://www.irctc.co.in/nget/enquiry/alerts",
            "title": "IRCTC Alerts",
            "body_text": "Travel alerts",
            "inspection_completeness": "complete",
            "source": "controlled_staging",
        })
        obs_mal = run_shadow_observation({
            "url": "http://amaz0n-security-verify.xyz/login",
            "title": "Amazon Suspended",
            "body_text": "Enter password CVV OTP",
            "has_password_input": True,
            "has_card_input": True,
            "has_otp_input": True,
            "external_form_action": True,
            "is_https": False,
            "inspection_completeness": "complete",
            "source": "synthetic_fixture",
        })
        obs_unrev = run_shadow_observation({
            "url": "https://unreviewed.example.com/",
            "inspection_completeness": "complete",
            "source": "authorized_real_world",
        })
        obs_fail = run_shadow_observation({
            "url": "https://failed.example.com/",
            "inspection_completeness": "failed",
            "source": "authorized_real_world",
        })

        r1 = submit_human_review(obs1, "rev-1", "confirmed_legitimate", "Verified official IRCTC railway portal.")
        r2 = submit_human_review(obs2, "rev-1", "confirmed_legitimate", "Verified IRCTC alerts page.")
        r_mal = submit_human_review(obs_mal, "rev-1", "confirmed_malicious", "Confirmed typosquatted phishing fixture.")

        summary = compute_statistical_evidence_summary(
            [obs1, obs2, obs_mal, obs_unrev, obs_fail],
            [r1, r2, r_mal],
        )
        self.assertEqual(summary["total_observations"], 5)
        self.assertEqual(summary["unique_confirmed_domains"], 2)  # irctc.co.in + amaz0n-security-verify.xyz
        self.assertEqual(summary["confirmed_legitimate_domains"], 1)
        self.assertEqual(summary["confirmed_malicious_domains"], 1)
        self.assertEqual(summary["excluded_failed_or_unreviewed"], 2)
        self.assertEqual(summary["fp_denominator"], 1)
        self.assertEqual(summary["fn_denominator"], 1)
        self.assertIsNotNone(summary["fpr_wilson_95_ci"])
        self.assertFalse(summary["checkpoint_3000_met"])
        self.assertEqual(summary["provenance_counts"]["controlled_staging"], 2)
        self.assertEqual(summary["provenance_counts"]["synthetic_fixture"], 1)
        self.assertEqual(summary["provenance_counts"]["authorized_real_world"], 2)


if __name__ == "__main__":
    unittest.main()
