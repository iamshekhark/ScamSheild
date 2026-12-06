"""Automated Tests for Phase 5.4 Shadow Observation, Isolation, Privacy & Review Pipeline."""

import os
import sys
import tempfile
import unittest

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from website_model.shadow_pipeline import (  # noqa: E402
    SCHEMA_VERSION,
    _run_candidate_website_model,
    build_reviewed_dataset_v5_4,
    classify_disagreement,
    privacy_safe_url,
    redact_sensitive_text,
    run_shadow_observation,
    submit_human_review,
)


class TestPhase54ShadowPipeline(unittest.TestCase):
    def test_privacy_redaction_and_url_sanitization(self):
        raw = "https://login.example.com/auth?code=SECRET123&otp=998877&token=abc&page=1"
        safe = privacy_safe_url(raw)
        self.assertIn("page=1", safe)
        self.assertNotIn("SECRET123", safe)
        self.assertNotIn("998877", safe)
        self.assertNotIn("abc", safe)

        txt = "Authorization: Bearer myjwt123\nCookie: sid=xyz\notp=445566 card=4111222233334444"
        red = redact_sensitive_text(txt)
        self.assertNotIn("myjwt123", red)
        self.assertNotIn("sid=xyz", red)
        self.assertNotIn("445566", red)
        self.assertNotIn("4111222233334444", red)

    def test_shadow_execution_schema_and_production_isolation(self):
        evidence = {
            "url": "https://www.irctc.co.in/nget/train-search?token=secret",
            "title": "IRCTC eTicketing",
            "body_text": "Book train ticket, convenience fee applies.",
            "is_https": True,
            "production_verdict": "SAFE SIGNALS DETECTED",
            "production_score": 0,
            "deterministic_rule_ids": [],
            "inspection_completeness": "complete",
        }
        obs = run_shadow_observation(evidence, user_id="analyst-1")
        self.assertEqual(obs["schema_version"], SCHEMA_VERSION)
        self.assertFalse(obs["evidence_provenance"]["raw_html_stored"])
        self.assertTrue(obs["evidence_provenance"]["pii_redacted"])
        self.assertNotIn("secret", obs["privacy_safe_url"])
        self.assertEqual(obs["website_v1_1_output"]["status"], "executed")
        self.assertEqual(obs["website_v1_2_output"]["status"], "executed")
        self.assertFalse(obs["website_v1_1_output"]["production_active"])
        self.assertFalse(obs["website_v1_2_output"]["production_active"])
        # Production verdict/score in evidence are never mutated by shadow models
        self.assertEqual(obs["production_verdict"], "SAFE SIGNALS DETECTED")
        self.assertEqual(obs["production_score"], 0)

    def test_missing_artifact_and_incomplete_inspection(self):
        missing = _run_candidate_website_model("website-content-model-v99.0.0", {"url": "https://example.com"})
        self.assertEqual(missing["status"], "unavailable")

        obs_fail = run_shadow_observation({
            "url": "https://blocked.example.com/",
            "inspection_completeness": "failed",
            "production_verdict": "UNABLE TO INSPECT",
            "production_score": 0,
            "error_info": "Connection timed out",
        })
        self.assertEqual(obs_fail["disagreement_category"], "inspection_failure")

        obs_partial = run_shadow_observation({
            "url": "https://partial.example.com/",
            "inspection_completeness": "partial",
            "production_verdict": "SAFE SIGNALS DETECTED",
            "production_score": 0,
        })
        self.assertEqual(obs_partial["disagreement_category"], "missing_evidence")

    def test_disagreement_classification(self):
        self.assertEqual(
            classify_disagreement(0, "complete", {"status": "executed", "predicted_label": "legitimate", "calibrated_probability": 0.1}, {"status": "executed", "predicted_label": "phishing", "calibrated_probability": 0.85}, {"status": "executed", "predicted_label": "legitimate", "calibrated_probability": 0.2}),
            "potential_false_positive",
        )
        self.assertEqual(
            classify_disagreement(90, "complete", {"status": "executed", "predicted_label": "legitimate", "calibrated_probability": 0.1}, {"status": "executed", "predicted_label": "legitimate", "calibrated_probability": 0.1}, {"status": "executed", "predicted_label": "legitimate", "calibrated_probability": 0.1}),
            "potential_false_negative",
        )

    def test_human_review_and_dataset_poisoning_prevention(self):
        obs1 = run_shadow_observation({"url": "https://a.example.com/", "inspection_completeness": "complete", "production_score": 0})
        obs2 = run_shadow_observation({"url": "https://a.example.com/", "inspection_completeness": "complete", "production_score": 0})  # duplicate
        obs3 = run_shadow_observation({"url": "https://bad.example.xyz/login", "inspection_completeness": "complete", "production_score": 90})
        obs_fail = run_shadow_observation({"url": "https://fail.example.com/", "inspection_completeness": "failed", "production_score": 0})

        with self.assertRaises(ValueError):
            submit_human_review(obs1, "rev-1", "confirmed_legitimate", "short")
        with self.assertRaises(ValueError):
            submit_human_review(obs_fail, "rev-1", "confirmed_legitimate", "Valid evidence note for failed scan")

        r1 = submit_human_review(obs1, "rev-1", "confirmed_legitimate", "Verified official domain via DNS and TLS cert.")
        r2 = submit_human_review(obs2, "rev-1", "confirmed_legitimate", "Duplicate observation of a.example.com.")
        r3 = submit_human_review(obs3, "rev-1", "inconclusive", "Needs manual follow-up.")

        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = build_reviewed_dataset_v5_4([obs1, obs2, obs3, obs_fail], [r1, r2, r3], output_dir=tmpdir)
            self.assertEqual(manifest["approved_count"], 1)
            self.assertEqual(manifest["skipped_duplicates"], 1)
            self.assertEqual(manifest["skipped_unreviewed_or_inconclusive"], 2)
            self.assertTrue(manifest["zero_domain_leakage"])


if __name__ == "__main__":
    unittest.main()
