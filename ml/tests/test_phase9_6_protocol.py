"""Phase 9.6 Dataset Integrity, Grouping, Leakage, and Guard Tests."""

import csv
import json
import os
import sys
import unittest

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

from phase9_6.grouping import canonicalize_and_group  # noqa: E402
from phase9_6.locked_test_guard import load_locked_final_test_path, verify_manifest_hashes  # noqa: E402

P96_DIR = os.path.join(REPO_ROOT, "scamshield-intelligence", "phase9_6")


class TestPhase96Protocol(unittest.TestCase):
    def test_psl_paas_idn_ip_and_malformed_grouping(self):
        # Nested subdomain on standard TLD
        g1 = canonicalize_and_group("https://a.b.c.uipath.com/login")
        self.assertEqual(g1["registrable_domain"], "uipath.com")
        self.assertEqual(g1["hosting_provider"], "independent_domain")
        self.assertEqual(g1["evaluation_group_id"], "uipath.com")

        # Multi-part PSL suffix
        g2 = canonicalize_and_group("https://www.irctc.co.in/nget/train-search")
        self.assertEqual(g2["registrable_domain"], "irctc.co.in")

        # PaaS tenant isolation
        g3 = canonicalize_and_group("https://signincorrect.framer.website/")
        self.assertEqual(g3["hosting_provider"], "framer.website")
        self.assertEqual(g3["tenant_identifier"], "signincorrect.framer.website")
        self.assertEqual(g3["evaluation_group_id"], "signincorrect.framer.website")

        g4 = canonicalize_and_group("https://preview.app123.vercel.app/home")
        self.assertEqual(g4["hosting_provider"], "vercel.app")
        self.assertEqual(g4["tenant_identifier"], "app123.vercel.app")

        # IDN / Punycode
        g5 = canonicalize_and_group("https://bücher.example.de/path")
        self.assertTrue(g5["hostname"].startswith("xn--"))
        self.assertEqual(g5["registrable_domain"], "example.de")

        # IPv4 & IPv6
        g6 = canonicalize_and_group("http://192.168.1.10/login.php")
        self.assertEqual(g6["hosting_provider"], "ip_literal")
        self.assertEqual(g6["registrable_domain"], "192.168.1.10")

        g7 = canonicalize_and_group("http://[::1]:8080/test")
        self.assertEqual(g7["hosting_provider"], "ip_literal")

        # Unknown suffix & malformed empty
        g8 = canonicalize_and_group("https://portal.unknownlocaltld/app")
        self.assertEqual(g8["registrable_domain"], "portal.unknownlocaltld")
        g9 = canonicalize_and_group("")
        self.assertEqual(g9["registrable_domain"], "unknown_domain")

    def test_zero_cross_split_leakage_and_provider_holdout(self):
        split_names = ["train", "calibration", "dev_val", "locked_final_test", "provider_heldout_eval"]
        splits = {}
        for name in split_names:
            with open(os.path.join(P96_DIR, f"{name}.csv"), encoding="utf-8") as f:
                splits[name] = list(csv.DictReader(f))

        held_out_provs = {"netlify.app", "web.app", "firebaseapp.com"}
        for name in ("train", "calibration", "dev_val", "locked_final_test"):
            for r in splits[name]:
                self.assertNotIn(r["hosting_provider"], held_out_provs, f"Held-out provider leaked into {name}")

        # Check zero evaluation_group_id, url, and near_dup_key overlap across ALL split pairs
        for i, a in enumerate(split_names):
            groups_a = {r["evaluation_group_id"] for r in splits[a]}
            urls_a = {r["url"] for r in splits[a]}
            nd_a = {r["near_dup_key"] for r in splits[a]}
            non_paas_doms_a = {r["registrable_domain"] for r in splits[a] if r["hosting_provider"] == "independent_domain"}
            for b in split_names[i + 1:]:
                groups_b = {r["evaluation_group_id"] for r in splits[b]}
                urls_b = {r["url"] for r in splits[b]}
                nd_b = {r["near_dup_key"] for r in splits[b]}
                non_paas_doms_b = {r["registrable_domain"] for r in splits[b] if r["hosting_provider"] == "independent_domain"}
                self.assertEqual(len(groups_a & groups_b), 0, f"Tenant/group leakage between {a} and {b}")
                self.assertEqual(len(urls_a & urls_b), 0, f"Exact URL leakage between {a} and {b}")
                self.assertEqual(len(nd_a & nd_b), 0, f"Near-duplicate leakage between {a} and {b}")
                self.assertEqual(len(non_paas_doms_a & non_paas_doms_b), 0, f"Domain leakage between {a} and {b}")

    def test_provenance_completeness_and_fn_isolation(self):
        with open(os.path.join(P96_DIR, "historical_fn_regression.csv"), encoding="utf-8") as f:
            fn_rows = list(csv.DictReader(f))
        fn_urls = {r["url"] for r in fn_rows}
        self.assertIn("https://signincorrect.framer.website/", fn_urls)
        self.assertIn("https://caixa.seuapoioempresarial.com/", fn_urls)

        with open(os.path.join(P96_DIR, "locked_final_test.csv"), encoding="utf-8") as f:
            locked_rows = list(csv.DictReader(f))
        locked_urls = {r["url"] for r in locked_rows}
        self.assertEqual(len(fn_urls & locked_urls), 0)

        for r in locked_rows + fn_rows:
            for col in ("evidence_source", "retrieval_date", "label_provenance", "evidence_type", "verification_status"):
                self.assertTrue(bool(r[col].strip()), f"Missing {col} in {r['url']}")

    def test_manifest_integrity_and_locked_test_guard(self):
        self.assertTrue(verify_manifest_hashes())
        with self.assertRaises(PermissionError):
            load_locked_final_test_path(mode="feature_dev")
        os.environ["SCAMSHIELD_FINAL_EVAL"] = "1"
        try:
            path = load_locked_final_test_path(mode="final_evaluation")
            self.assertTrue(os.path.exists(path))
        finally:
            os.environ.pop("SCAMSHIELD_FINAL_EVAL", None)


if __name__ == "__main__":
    unittest.main()
