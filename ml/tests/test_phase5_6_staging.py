"""Automated Staging Configuration, Rate Limit & Security Tests for Phase 5.6."""

import os
import sys
import unittest
from fastapi.testclient import TestClient

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ML_ROOT not in sys.path:
    sys.path.insert(0, ML_ROOT)

import shadow_service.app as shadow_app_mod  # noqa: E402


class TestPhase56Staging(unittest.TestCase):
    def test_staging_artifacts_exist_without_hardcoded_secrets(self):
        for rel in ("shadow_service/Dockerfile", "shadow_service/render.staging.yaml", "shadow_service/.env.staging.example"):
            p = os.path.join(ML_ROOT, rel)
            self.assertTrue(os.path.exists(p), f"Missing staging artifact: {rel}")
            with open(p, encoding="utf-8") as f:
                txt = f.read()
            self.assertIn("staging", txt.lower())
            self.assertNotIn("eyJ", txt)  # no JWTs or hardcoded tokens

    def test_staging_environment_ready_and_rate_limiting(self):
        old_env = os.environ.get("SHADOW_ENVIRONMENT")
        old_rl = shadow_app_mod.RATE_LIMIT_PER_MIN
        os.environ["SHADOW_ENVIRONMENT"] = "staging"
        os.environ["SHADOW_BRIDGE_TOKENS"] = "stg-tok-1"
        shadow_app_mod.RATE_LIMIT_PER_MIN = 3
        try:
            app = shadow_app_mod.create_app()
            client = TestClient(app)
            r = client.get("/ready").json()
            self.assertEqual(r["environment"], "staging")
            self.assertFalse(r["production_active"])

            headers = {"Authorization": "Bearer stg-tok-1"}
            payload = {"inspection_id": "rl_test", "url": "https://www.amazon.in/"}
            for _ in range(3):
                self.assertEqual(client.post("/v1/shadow/url", json=payload, headers=headers).status_code, 200)
            # 4th request within 60s hits 429 rate limit
            self.assertEqual(client.post("/v1/shadow/url", json=payload, headers=headers).status_code, 429)
        finally:
            shadow_app_mod.RATE_LIMIT_PER_MIN = old_rl
            if old_env is None:
                os.environ.pop("SHADOW_ENVIRONMENT", None)
            else:
                os.environ["SHADOW_ENVIRONMENT"] = old_env

    def test_90_day_retention_and_https_bridge_guard(self):
        root = os.path.dirname(ML_ROOT)
        with open(os.path.join(root, "supabase/migrations/20261126000000_phase5_4_shadow_observation.sql"), encoding="utf-8") as f:
            sql = f.read()
        self.assertIn("interval '90 days'", sql)

        with open(os.path.join(root, "supabase/functions/inspect-website/index.ts"), encoding="utf-8") as f:
            fn_src = f.read()
        self.assertIn("bridge_insecure_url", fn_src)


if __name__ == "__main__":
    unittest.main()
