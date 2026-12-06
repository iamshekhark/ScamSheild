"""
ScamShield Phase 9.2 — Candidate Training & Head-to-Head Evaluation (v2.0.0 vs v3.0.0 vs v3.1.0-shadow).
Uses the exact same domain-grouped train (8,644), calibration (1,735), and untouched test (1,957) splits.
"""

import csv
import json
import os
import sys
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

from calibration.calibrate import get_raw_scores_and_probs  # noqa: E402
from phase9.evidence_fusion import evaluate_evidence_fusion  # noqa: E402
from phase9.features_v3_1 import Phase9_2UrlFeaturizer  # noqa: E402
from quality_analyzer import normalize_url  # noqa: E402
from train_and_evaluate_phase9 import compute_metrics, load_intelligence_records, phase5_regression_cases  # noqa: E402

ARTIFACTS_DIR = os.path.join(ML_ROOT, "artifacts")
REPORTS_DIR = os.path.join(ML_ROOT, "reports")
FIXTURES_PATH = os.path.join(REPO_ROOT, "scamshield-intelligence", "fixtures", "phase9_2_shared_hosting_fixtures.csv")


def predict_v2_batch(bundle: Dict[str, Any], urls: List[str]) -> np.ndarray:
    classes = list(bundle["classes"])
    pos_idx = classes.index("phishing") if "phishing" in classes else 1
    out = []
    for u in urls:
        norm = normalize_url(u)
        X = bundle["featurizer"]([{"url": norm}])
        logits, rp = get_raw_scores_and_probs(bundle["model"], X, classes)
        out.append(float(bundle["calibrator"].transform_probs(logits, rp)[0][pos_idx]))
    return np.array(out)


def main():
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

    # Train v3.1.0-shadow strictly on train_idx + cal_idx (zero leakage with test_idx)
    featurizer = Phase9_2UrlFeaturizer(max_features=3500)
    X_train = featurizer.fit_transform(urls[train_idx].tolist())
    X_cal = featurizer.transform(urls[cal_idx].tolist())
    X_test = featurizer.transform(urls[test_idx].tolist())

    base_clf = LogisticRegression(C=1.5, max_iter=1000, class_weight="balanced", random_state=42)
    base_clf.fit(X_train, y[train_idx])

    cal_clf = CalibratedClassifierCV(FrozenEstimator(base_clf), method="sigmoid")
    cal_clf.fit(X_cal, y[cal_idx])

    shadow_path = os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.1.0-shadow.joblib")
    joblib.dump(
        {
            "model_version": "url-model-v3.1.0-shadow",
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

    # Load v2.0.0 and v3.0.0-shadow for head-to-head comparison
    v2_bundle = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v2.0.0.joblib"))
    v3_bundle = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.0.0-shadow.joblib"))

    test_urls = urls[test_idx].tolist()
    p_v2_test = predict_v2_batch(v2_bundle, test_urls)
    p_v3_test = v3_bundle["calibrator"].predict_proba(v3_bundle["featurizer"].transform(test_urls))[:, 1]
    p_v31_test = cal_clf.predict_proba(X_test)[:, 1]

    # Shared-hosting & hard-negative fixtures
    fixtures = list(csv.DictReader(open(FIXTURES_PATH, encoding="utf-8")))
    fx_urls = [f["url"] for f in fixtures]
    fx_y = np.array([1 if f["expected_label"] == "CONFIRMED_MALICIOUS" else 0 for f in fixtures])
    p_v2_fx = predict_v2_batch(v2_bundle, fx_urls)
    p_v3_fx = v3_bundle["calibrator"].predict_proba(v3_bundle["featurizer"].transform(fx_urls))[:, 1]
    p_v31_fx = cal_clf.predict_proba(featurizer.transform(fx_urls))[:, 1]

    # Phase 5 18-case suite
    p5_cases = phase5_regression_cases()
    p5_urls = [c["url"] for c in p5_cases]
    p5_y = np.array([1 if c["expected"] == "malicious" else 0 for c in p5_cases])
    p_v2_p5 = predict_v2_batch(v2_bundle, p5_urls)
    p_v3_p5 = v3_bundle["calibrator"].predict_proba(v3_bundle["featurizer"].transform(p5_urls))[:, 1]
    p_v31_p5 = cal_clf.predict_proba(featurizer.transform(p5_urls))[:, 1]

    # 5 FN URLs: URL-only vs Evidence Fusion (with DOM/redirect signals from fixture)
    fn_urls = [
        "https://signincorrect.framer.website/",
        "https://www.slp.gdmaoka.com/",
        "https://www.wlu.gdmaoka.com/",
        "https://caixa.seuapoioempresarial.com/",
        "https://ra-krxu.vercel.app/",
    ]
    fn_results = []
    for f_row in fixtures[:5]:
        u = f_row["url"]
        prob_v3 = float(v3_bundle["calibrator"].predict_proba(v3_bundle["featurizer"].transform([u]))[0][1])
        prob_v31 = float(cal_clf.predict_proba(featurizer.transform([u]))[0][1])
        fusion_url_only = evaluate_evidence_fusion(u, prob_v31, "url-model-v3.1.0-shadow", [], threat_intel_hit=False, dom_inspected=False)
        fusion_with_dom = evaluate_evidence_fusion(
            u, prob_v31, "url-model-v3.1.0-shadow", [],
            threat_intel_hit=False, dom_inspected=True,
            dom_signals={
                "has_dom_login_form": f_row["has_dom_login_form"] == "true",
                "external_form_action": f_row["external_form_action"] == "true",
                "suspicious_redirect": f_row["suspicious_redirect"] == "true",
            },
        )
        fn_results.append({
            "url": u,
            "v3_prob": round(prob_v3, 4),
            "v31_prob": round(prob_v31, 4),
            "fusion_url_only_verdict": fusion_url_only["final_verdict"],
            "fusion_url_only_completeness": fusion_url_only["inspection_completeness"],
            "fusion_with_dom_verdict": fusion_with_dom["final_verdict"],
            "fusion_with_dom_score": fusion_with_dom["final_risk_score"],
        })

    # Legitimate shared-hosting FP check
    legit_paas_rows = [f for f in fixtures if f["expected_label"] == "CONFIRMED_LEGITIMATE"]
    legit_paas_probs_v31 = cal_clf.predict_proba(featurizer.transform([f["url"] for f in legit_paas_rows]))[:, 1]
    legit_paas_probs_v2 = predict_v2_batch(v2_bundle, [f["url"] for f in legit_paas_rows])

    out = {
        "untouched_test_n1957": {
            "v2.0.0": compute_metrics(y[test_idx], p_v2_test, 0.50),
            "v3.0.0-shadow": compute_metrics(y[test_idx], p_v3_test, 0.50),
            "v3.1.0-shadow": compute_metrics(y[test_idx], p_v31_test, 0.50),
        },
        "phase5_18_cases": {
            "v2.0.0": {"fp": int(np.sum((p_v2_p5 >= 0.50) & (p5_y == 0))), "fn": int(np.sum((p_v2_p5 < 0.50) & (p5_y == 1)))},
            "v3.0.0-shadow": {"fp": int(np.sum((p_v3_p5 >= 0.50) & (p5_y == 0))), "fn": int(np.sum((p_v3_p5 < 0.50) & (p5_y == 1)))},
            "v3.1.0-shadow": {"fp": int(np.sum((p_v31_p5 >= 0.50) & (p5_y == 0))), "fn": int(np.sum((p_v31_p5 < 0.50) & (p5_y == 1)))},
        },
        "shared_hosting_17_fixtures": {
            "v2.0.0": {"fp": int(np.sum((p_v2_fx >= 0.50) & (fx_y == 0))), "fn": int(np.sum((p_v2_fx < 0.50) & (fx_y == 1)))},
            "v3.0.0-shadow": {"fp": int(np.sum((p_v3_fx >= 0.50) & (fx_y == 0))), "fn": int(np.sum((p_v3_fx < 0.50) & (fx_y == 1)))},
            "v3.1.0-shadow": {"fp": int(np.sum((p_v31_fx >= 0.50) & (fx_y == 0))), "fn": int(np.sum((p_v31_fx < 0.50) & (fx_y == 1)))},
        },
        "legitimate_shared_hosting_8_cases": {
            "v2.0.0_fp": int(np.sum(legit_paas_probs_v2 >= 0.50)),
            "v3.1.0_fp": int(np.sum(legit_paas_probs_v31 >= 0.50)),
            "v3.1.0_max_prob": round(float(np.max(legit_paas_probs_v31)), 4),
        },
        "five_fn_fixtures_analysis": fn_results,
    }

    with open(os.path.join(REPORTS_DIR, "phase9_2_eval_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
