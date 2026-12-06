"""
ScamShield Phase 9.6 — Locked Final Test Guard & Manifest Integrity Verifier.
Prevents accidental access to `locked_final_test.csv` during feature engineering
or threshold tuning unless `SCAMSHIELD_FINAL_EVAL=1` is explicitly provided.
"""

import hashlib
import json
import os

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MANIFEST_PATH = os.path.join(REPO_ROOT, "scamshield-intelligence", "phase9_6", "phase9_6_split_manifest.json")


def verify_manifest_hashes(manifest_path: str = MANIFEST_PATH) -> bool:
    manifest = json.load(open(manifest_path, encoding="utf-8"))
    for name, info in manifest["splits"].items():
        fpath = os.path.join(REPO_ROOT, info["path"])
        if not os.path.exists(fpath):
            raise FileNotFoundError(f"Missing split file for {name}: {fpath}")
        h = hashlib.sha256()
        with open(fpath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        if h.hexdigest() != info["sha256"]:
            raise ValueError(f"SHA-256 mismatch on split {name}")
    return True


def load_locked_final_test_path(mode: str = "feature_dev") -> str:
    if mode != "final_evaluation" or os.environ.get("SCAMSHIELD_FINAL_EVAL") != "1":
        raise PermissionError(
            "Access to locked_final_test.csv is blocked during feature engineering / threshold tuning. "
            "Set mode='final_evaluation' and SCAMSHIELD_FINAL_EVAL=1 only for final locked evaluation."
        )
    verify_manifest_hashes()
    return os.path.join(REPO_ROOT, "scamshield-intelligence", "phase9_6", "locked_final_test.csv")
