"""Phase 9.7 Source Registry, Manifest Integrity & Locked-Test Preservation Tests."""

import json
import os
import sys
import unittest

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from phase9_6.locked_test_guard import verify_manifest_hashes  # noqa: E402

P97_DIR = os.path.join(REPO_ROOT, "scamshield-intelligence", "phase9_7")


class TestPhase97Expansion(unittest.TestCase):
    def test_phase96_locked_test_preserved(self):
        self.assertTrue(verify_manifest_hashes())

    def test_source_registry_and_manifest_completeness(self):
        reg = json.load(open(os.path.join(P97_DIR, "source_registry.json"), encoding="utf-8"))
        self.assertGreaterEqual(len(reg["sources"]), 8)
        for s in reg["sources"]:
            for k in ("source_name", "url", "license", "collection_method", "original_label_semantics", "redistribution_permitted", "availability_status"):
                self.assertIn(k, s)

        man = json.load(open(os.path.join(P97_DIR, "proposed_future_test_manifest.json"), encoding="utf-8"))
        self.assertTrue(man["phase9_6_locked_test_untouched"])
        self.assertEqual(man["statistical_gap"]["required_real_legit_domains_for_0_10_pct_fpr"], 3838)
        self.assertEqual(man["statistical_gap"]["remaining_legit_domain_gap"], 3818)


if __name__ == "__main__":
    unittest.main()
