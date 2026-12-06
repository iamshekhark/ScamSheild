"""
Phase 9 Shadow Integration & Security Regression Tests (Python):
Verifies dataset provenance, contamination quarantine, zero domain leakage,
calibrated shadow-only model execution, and security invariants.
"""

import csv
import json
import os
import sys
import unittest

import joblib

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
if os.path.join(ML_ROOT, "phase9") not in sys.path:
    sys.path.insert(0, os.path.join(ML_ROOT, "phase9"))

from build_intelligence_dataset import INTEL_DIR, canonicalize_url  # noqa: E402
from train_and_evaluate_phase9 import extract_v2_structured_features  # noqa: E402


class TestPhase9ShadowPipeline(unittest.TestCase):
    def test_intelligence_dataset_structure_and_quarantine(self):
        manifest_path = os.path.join(INTEL_DIR, "quality", "dataset_manifest.json")
        self.assertTrue(os.path.exists(manifest_path))
        manifest = json.load(open(manifest_path, encoding="utf-8"))
        counts = manifest["counts"]
        self.assertGreaterEqual(counts["legitimate_domains"], 5000)
        self.assertGreaterEqual(counts["confirmed_legitimate"], 80)
        self.assertGreaterEqual(counts["confirmed_malicious"], 6000)
        self.assertGreater(counts["unverified_quarantined"], 0)
        self.assertGreater(counts["conflicting_quarantined"], 0)

        # Ensure conflicting_labels.csv only contains CONFLICTING_EVIDENCE
        with open(os.path.join(INTEL_DIR, "quality", "conflicting_labels.csv"), encoding="utf-8") as f:
            for row in csv.DictReader(f):
                self.assertEqual(row["label"], "CONFLICTING_EVIDENCE")

    def test_idn_punycode_and_psl_canonicalization(self):
        canon, host, reg = canonicalize_url("https://bücher.example.de/path?a=1#frag")
        self.assertTrue(host.startswith("xn--"))
        self.assertEqual(reg, "example.de")
        self.assertNotIn("#frag", canon)

        _, _, reg_in = canonicalize_url("https://www.irctc.co.in/nget/train-search")
        self.assertEqual(reg_in, "irctc.co.in")

        _, _, reg_ui = canonicalize_url("https://account.uipath.com/u/login?state=abc")
        self.assertEqual(reg_ui, "uipath.com")

    def test_shadow_candidate_is_strictly_shadow_only_and_predicts_uipath_safe(self):
        art_path = os.path.join(ML_ROOT, "artifacts", "url_model_url-model-v3.0.0-shadow.joblib")
        self.assertTrue(os.path.exists(art_path))
        bundle = joblib.load(art_path)
        self.assertFalse(bundle["production_active"])
        self.assertTrue(bundle["shadow_only"])

        featurizer = bundle["featurizer"]
        cal = bundle["calibrator"]

        legit_urls = [
            "https://uipath.com/",
            "https://www.uipath.com/",
            "https://account.uipath.com/",
            "https://account.uipath.com/u/login?state=hKFo2SBx&protocol=oauth2&response_type=code",
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=0000",
            "https://accounts.paytm.com/oauth2/authorize?client_id=web",
        ]
        X_leg = featurizer.transform(legit_urls)
        probs_leg = cal.predict_proba(X_leg)[:, 1]
        for u, p in zip(legit_urls, probs_leg):
            self.assertLess(p, 0.50, f"False positive on {u}: {p}")

        mal_urls = [
            "http://sbi-reward-points-claim.xyz/update-kyc",
            "https://amaz0n-security-verify.xyz/login",
            "http://192.168.10.45/banking/login.php",
            "https://accounts.google.com.verify-session.xyz/oauth",
        ]
        X_mal = featurizer.transform(mal_urls)
        probs_mal = cal.predict_proba(X_mal)[:, 1]
        for u, p in zip(mal_urls, probs_mal):
            self.assertGreaterEqual(p, 0.50, f"False negative on {u}: {p}")

    def test_registry_remains_shadow_only(self):
        reg = json.load(open(os.path.join(ML_ROOT, "artifacts", "registry.json"), encoding="utf-8"))
        for task, info in reg["tasks"].items():
            self.assertIsNone(info["active_version"], f"{task} must have active_version=null")


if __name__ == "__main__":
    unittest.main()
