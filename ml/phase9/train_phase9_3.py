"""
ScamShield Phase 9.3 (Phases 5-6):
Train `url-model-v3.2.0-shadow` on balanced shared-hosting + main intelligence train/cal splits,
and compare v2.0.0, v3.0.0-shadow, v3.1.0-shadow, and v3.2.0-shadow across all 6 evaluation suites.
"""

import csv
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "phase9")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from phase9.features_v3_2 import Phase9_3UrlFeaturizer  # noqa: E402
from phase9.train_phase9_2 import predict_v2_batch  # noqa: E402
from train_and_evaluate_phase9 import compute_metrics, load_intelligence_records, phase5_regression_cases  # noqa: E402

ARTIFACTS_DIR = os.path.join(ML_ROOT, "artifacts")
REPORTS_DIR = os.path.join(ML_ROOT, "reports")
SHARED_TRAIN_PATH = os.path.join(REPO_ROOT, "scamshield-intelligence", "shared_hosting", "shared_hosting_dataset.csv")
SHARED_EVAL_PATH = os.path.join(REPO_ROOT, "scamshield-intelligence", "shared_hosting", "new_independent_paas_eval.csv")
FIXTURES_17_PATH = os.path.join(REPO_ROOT, "scamshield-intelligence", "fixtures", "phase9_2_shared_hosting_fixtures.csv")


def eval_binary_counts(probs: np.ndarray, y_true: np.ndarray, thr: float = 0.50) -> Dict[str, int]:
    pred = (probs >= thr).astype(int)
    return {
        "fp": int(np.sum((pred == 1) & (y_true == 0))),
        "fn": int(np.sum((pred == 0) & (y_true == 1))),
        "tp": int(np.sum((pred == 1) & (y_true == 1))),
        "tn": int(np.sum((pred == 0) & (y_true == 0))),
    }


def main():
    # 1. Exact Phase 9 split
    records = load_intelligence_records()
    dedup = {r["url"]: r for r in records}
    records = list(dedup.values())

    urls = np.array([r["url"] for r in records])
    y = np.array([1 if r["label"] == "CONFIRMED_MALICIOUS" else 0 for r in records])
    groups = np.array([r["registrable_domain"] for r in records])

    gss1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=42)
    train_idx, temp_idx = next(gss1.split(urls, y, groups))
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=42)
    cal_rel, test_rel = next(gss2.split(urls[temp_idx], y[temp_idx], groups[temp_idx]))
    cal_idx = temp_idx[cal_rel]
    test_idx = temp_idx[test_rel]

    # 2. Load CONFIRMED_LEGITIMATE shared-hosting examples (excluding UNKNOWN)
    shared_rows = [
        r for r in csv.DictReader(open(SHARED_TRAIN_PATH, encoding="utf-8"))
        if r["label"] == "CONFIRMED_LEGITIMATE"
    ]
    # Verify zero overlap with held-out evaluation sets
    fx17 = list(csv.DictReader(open(FIXTURES_17_PATH, encoding="utf-8")))
    paas_eval = list(csv.DictReader(open(SHARED_EVAL_PATH, encoding="utf-8")))
    heldout_hosts = {r["url"] for r in fx17} | {r["url"] for r in paas_eval} | set(urls[test_idx].tolist())
    shared_rows = [r for r in shared_rows if r["url"] not in heldout_hosts]

    # Split shared_rows 80/20 into train / cal
    n_sh_train = int(len(shared_rows) * 0.8)
    sh_train_urls = [r["url"] for r in shared_rows[:n_sh_train]]
    sh_cal_urls = [r["url"] for r in shared_rows[n_sh_train:]]

    train_urls_all = urls[train_idx].tolist() + sh_train_urls
    train_y_all = np.concatenate([y[train_idx], np.zeros(len(sh_train_urls), dtype=int)])

    cal_urls_all = urls[cal_idx].tolist() + sh_cal_urls
    cal_y_all = np.concatenate([y[cal_idx], np.zeros(len(sh_cal_urls), dtype=int)])

    # 3. Train & Platt-calibrate v3.2.0-shadow
    featurizer = Phase9_3UrlFeaturizer(max_features=3500)
    X_train = featurizer.fit_transform(train_urls_all)
    X_cal = featurizer.transform(cal_urls_all)
    X_test = featurizer.transform(urls[test_idx].tolist())

    base_clf = LogisticRegression(C=1.5, max_iter=1000, class_weight="balanced", random_state=42)
    base_clf.fit(X_train, train_y_all)

    cal_clf = CalibratedClassifierCV(FrozenEstimator(base_clf), method="sigmoid")
    cal_clf.fit(X_cal, cal_y_all)

    shadow_path = os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.2.0-shadow.joblib")
    joblib.dump(
        {
            "model_version": "url-model-v3.2.0-shadow",
            "production_active": False,
            "shadow_only": True,
            "featurizer": featurizer,
            "base_model": base_clf,
            "calibrator": cal_clf,
            "calibration_method": "sigmoid_platt",
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
        shadow_path,
    )

    # 4. Evaluate all 4 models across all suites
    v2 = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v2.0.0.joblib"))
    v3 = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.0.0-shadow.joblib"))
    v31 = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.1.0-shadow.joblib"))

    def score_all(u_list: List[str]) -> Dict[str, np.ndarray]:
        return {
            "v2.0.0": predict_v2_batch(v2, u_list),
            "v3.0.0-shadow": v3["calibrator"].predict_proba(v3["featurizer"].transform(u_list))[:, 1],
            "v3.1.0-shadow": v31["calibrator"].predict_proba(v31["featurizer"].transform(u_list))[:, 1],
            "v3.2.0-shadow": cal_clf.predict_proba(featurizer.transform(u_list))[:, 1],
        }

    # Suite A: Original 1,957 untouched samples
    test_scores = score_all(urls[test_idx].tolist())
    suite_a = {m: compute_metrics(y[test_idx], s, 0.50) for m, s in test_scores.items()}

    # Suite B: Phase 5 18 hard-negative cases
    p5 = phase5_regression_cases()
    p5_y = np.array([1 if c["expected"] == "malicious" else 0 for c in p5])
    p5_scores = score_all([c["url"] for c in p5])
    suite_b = {m: eval_binary_counts(s, p5_y) for m, s in p5_scores.items()}

    # Suite C: 17 Phase 9.2 shared-hosting fixtures
    fx17_y = np.array([1 if r["expected_label"] == "CONFIRMED_MALICIOUS" else 0 for r in fx17])
    fx17_scores = score_all([r["url"] for r in fx17])
    suite_c = {m: eval_binary_counts(s, fx17_y) for m, s in fx17_scores.items()}

    # Suite D: New independent 16 PaaS evaluation set + per-provider breakdown
    paas_y = np.array([1 if r["label"] == "CONFIRMED_MALICIOUS" else 0 for r in paas_eval])
    paas_scores = score_all([r["url"] for r in paas_eval])
    suite_d = {m: eval_binary_counts(s, paas_y) for m, s in paas_scores.items()}

    per_provider_v32 = defaultdict(lambda: {"legit_fp": 0, "legit_n": 0, "mal_fn": 0, "mal_n": 0})
    for r, prob in zip(paas_eval, paas_scores["v3.2.0-shadow"]):
        prov = r["page_category"]
        if r["label"] == "CONFIRMED_LEGITIMATE":
            per_provider_v32[prov]["legit_n"] += 1
            if prob >= 0.50:
                per_provider_v32[prov]["legit_fp"] += 1
        else:
            per_provider_v32[prov]["mal_n"] += 1
            if prob < 0.50:
                per_provider_v32[prov]["mal_fn"] += 1

    # Suite E: 5 original FN cases
    fn5 = fx17[:5]
    fn5_scores = score_all([r["url"] for r in fn5])
    suite_e = [
        {
            "url": r["url"],
            "v2.0.0": round(float(fn5_scores["v2.0.0"][i]), 4),
            "v3.0.0-shadow": round(float(fn5_scores["v3.0.0-shadow"][i]), 4),
            "v3.1.0-shadow": round(float(fn5_scores["v3.1.0-shadow"][i]), 4),
            "v3.2.0-shadow": round(float(fn5_scores["v3.2.0-shadow"][i]), 4),
        }
        for i, r in enumerate(fn5)
    ]

    out = {
        "train_size": len(train_urls_all),
        "cal_size": len(cal_urls_all),
        "untouched_test_n1957": suite_a,
        "phase5_18_cases": suite_b,
        "shared_hosting_17_fixtures": suite_c,
        "new_independent_paas_16_eval": suite_d,
        "per_provider_v32_on_new_eval": dict(per_provider_v32),
        "five_original_fns": suite_e,
    }
    with open(os.path.join(REPORTS_DIR, "phase9_3_eval_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    print("UNTOUCHED TEST (n=1957):", {m: {"fp": v["fp"], "fn": v["fn"], "fpr": v["fpr"], "fnr": v["fnr"], "brier": v["brier"], "ece": v["ece"]} for m, v in suite_a.items()})
    print("PHASE 5 (18):", suite_b)
    print("SHARED HOSTING 17:", suite_c)
    print("NEW INDEPENDENT PAAS 16:", suite_d)
    print("PER PROVIDER v3.2.0:", dict(per_provider_v32))
    print("5 ORIGINAL FNs:", suite_e)


if __name__ == "__main__":
    main()
