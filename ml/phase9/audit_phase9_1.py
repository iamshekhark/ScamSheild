"""
ScamShield Phase 9.1 — Independent Audit & Model Comparison Script.
Produces `ml/reports/phase9_1_audit_data.json` with exact observed counts,
domain-cluster statistics, all 5 FN diagnostics, v1/v2/v3 comparison,
and calibration audit metrics.
"""

import csv
import json
import math
import os
import sys
from collections import Counter, defaultdict
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "phase9")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from build_intelligence_dataset import INTEL_DIR, canonicalize_url  # noqa: E402
from calibration.calibrate import get_raw_scores_and_probs  # noqa: E402
from quality_analyzer import normalize_url  # noqa: E402
from train_and_evaluate_phase9 import (  # noqa: E402
    compute_metrics,
    expected_calibration_error,
    load_intelligence_records,
    phase5_regression_cases,
    wilson_ci,
)

ARTIFACTS_DIR = os.path.join(ML_ROOT, "artifacts")
REPORTS_DIR = os.path.join(ML_ROOT, "reports")


def main():
    # 1. Label quality audit on scamshield-intelligence
    legit_urls = list(csv.DictReader(open(os.path.join(INTEL_DIR, "legitimate", "legitimate_urls.csv"), encoding="utf-8")))
    legit_domains = list(csv.DictReader(open(os.path.join(INTEL_DIR, "legitimate", "legitimate_domains.csv"), encoding="utf-8")))
    mal_urls = []
    for fn in ("verified_phishing_urls.csv", "verified_malware_urls.csv", "brand_impersonation.csv", "credential_harvesting_fixtures.csv"):
        p = os.path.join(INTEL_DIR, "malicious", fn)
        if os.path.exists(p):
            mal_urls.extend(list(csv.DictReader(open(p, encoding="utf-8"))))

    label_dist = Counter(r["label"] for r in legit_urls)
    source_dist = Counter(r["evidence_source"] for r in legit_urls)
    mal_domain_set = {r["registrable_domain"] for r in mal_urls}
    legit_in_mal_domains = [r for r in legit_urls if r["registrable_domain"] in mal_domain_set]

    # Check if any Tranco candidate was marked CONFIRMED_LEGITIMATE
    tranco_confirmed = [r for r in legit_urls if r["evidence_source"] == "tranco_top_1m" and r["label"] == "CONFIRMED_LEGITIMATE"]

    # 2. Reconstruct exact Phase 9 splits
    records = load_intelligence_records()
    dedup = {}
    for r in records:
        dedup[r["url"]] = r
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

    train_domains = set(groups[train_idx])
    cal_domains = set(groups[cal_idx])
    test_records = [records[i] for i in test_idx]
    legit_test = [r for r in test_records if r["label"] != "CONFIRMED_MALICIOUS"]
    mal_test = [r for r in test_records if r["label"] == "CONFIRMED_MALICIOUS"]

    domain_counts = Counter(r["registrable_domain"] for r in legit_test)
    multi_url_domains = {d: c for d, c in domain_counts.items() if c > 1}
    urls_per_domain_hist = Counter(domain_counts.values())

    # 3. Load v3.0.0-shadow and inspect all 5 FNs + calibration
    v3_bundle = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.0.0-shadow.joblib"))
    featurizer = v3_bundle["featurizer"]
    base_clf = v3_bundle["base_model"]
    cal_clf = v3_bundle["calibrator"]

    X_test_v3 = featurizer.transform(urls[test_idx].tolist())
    v3_raw_probs = base_clf.predict_proba(X_test_v3)[:, 1]
    v3_cal_probs = cal_clf.predict_proba(X_test_v3)[:, 1]

    # Cluster-level FPR on legitimate test domains
    leg_mask = y[test_idx] == 0
    fp_by_domain = defaultdict(int)
    for idx_pos, (r, p) in enumerate(zip(test_records, v3_cal_probs)):
        if r["label"] != "CONFIRMED_MALICIOUS" and p >= 0.50:
            fp_by_domain[r["registrable_domain"]] += 1

    n_dom_legit = len(domain_counts)
    fp_dom_count = len(fp_by_domain)
    dom_fpr_lo, dom_fpr_hi = wilson_ci(fp_dom_count, n_dom_legit)

    # All 5 False Negatives
    fn_details = []
    for r, raw_p, cal_p in zip(test_records, v3_raw_probs, v3_cal_probs):
        if r["label"] == "CONFIRMED_MALICIOUS" and cal_p < 0.50:
            fn_details.append({
                "url": r["url"],
                "hostname": r["hostname"],
                "registrable_domain": r["registrable_domain"],
                "evidence_source": r["evidence_source"],
                "page_category": r["page_category"],
                "raw_prob": round(float(raw_p), 6),
                "calibrated_prob": round(float(cal_p), 6),
            })

    # 4. Compare v1.0.0, v2.0.0, v3.0.0-shadow on exact same untouched test set (n=1,957)
    comparison = {"v3.0.0-shadow": compute_metrics(y[test_idx], v3_cal_probs, 0.50)}
    for mk, apath in (
        ("url-model-v1.0.0", os.path.join(ARTIFACTS_DIR, "url_model_url-model-v1.0.0.joblib")),
        ("url-model-v2.0.0", os.path.join(ARTIFACTS_DIR, "url_model_url-model-v2.0.0.joblib")),
    ):
        b = joblib.load(apath)
        classes = list(b["classes"])
        pos_idx = classes.index("phishing") if "phishing" in classes else 1
        probs = []
        for u in urls[test_idx].tolist():
            norm = normalize_url(u)
            X = b["featurizer"]([{"url": norm}])
            logits, rp = get_raw_scores_and_probs(b["model"], X, classes)
            p = b["calibrator"].transform_probs(logits, rp)[0][pos_idx]
            probs.append(float(p))
        comparison[mk] = compute_metrics(y[test_idx], np.array(probs), 0.50)

    # 5. Check external local datasets for additional unseen legitimate domains
    unseen_legit_candidates = set()
    for p in (
        os.path.join(ML_ROOT, "datasets", "splits_v5_1", "website_test.json"),
        os.path.join(ML_ROOT, "datasets", "splits_v2", "url_test.json"),
    ):
        if os.path.exists(p):
            d = json.load(open(p, encoding="utf-8"))
            for s in d.get("samples", []):
                if s.get("label") == "legitimate" and s.get("url"):
                    _, _, reg = canonicalize_url(s["url"])
                    if reg not in train_domains and reg not in cal_domains:
                        unseen_legit_candidates.add(reg)

    # Calibration stats on cal_idx vs test_idx
    X_cal_v3 = featurizer.transform(urls[cal_idx].tolist())
    v3_cal_fit_probs = cal_clf.predict_proba(X_cal_v3)[:, 1]
    cal_brier_cal_split = float(brier_score_loss(y[cal_idx], v3_cal_fit_probs))
    cal_ece_cal_split = float(expected_calibration_error(y[cal_idx], v3_cal_fit_probs))

    out = {
        "label_quality_audit": {
            "total_legitimate_domains": len(legit_domains),
            "total_legitimate_urls": len(legit_urls),
            "label_distribution": dict(label_dist),
            "source_distribution": dict(source_dist),
            "tranco_incorrectly_confirmed_count": len(tranco_confirmed),
            "legit_sharing_domain_with_malicious_count": len(legit_in_mal_domains),
            "legit_sharing_domain_examples": [r["url"] for r in legit_in_mal_domains[:5]],
        },
        "statistical_independence_audit": {
            "legit_test_urls": len(legit_test),
            "unique_legit_registrable_domains": n_dom_legit,
            "urls_per_domain_histogram": {str(k): v for k, v in sorted(urls_per_domain_hist.items())},
            "domains_with_multiple_urls": len(multi_url_domains),
            "multi_url_domain_examples": dict(list(multi_url_domains.items())[:10]),
            "fp_urls": int(sum(fp_by_domain.values())),
            "fp_domains": fp_dom_count,
            "domain_level_fpr": round(fp_dom_count / n_dom_legit, 6) if n_dom_legit else 0.0,
            "domain_level_wilson_95_ci": [round(dom_fpr_lo, 6), round(dom_fpr_hi, 6)],
        },
        "false_negatives_v3": fn_details,
        "model_comparison_untouched_test": comparison,
        "unseen_legit_domains_available_locally": len(unseen_legit_candidates),
        "calibration_audit": {
            "cal_split_size": int(len(cal_idx)),
            "cal_split_brier": round(cal_brier_cal_split, 6),
            "cal_split_ece": round(cal_ece_cal_split, 6),
            "test_split_brier": comparison["v3.0.0-shadow"]["brier"],
            "test_split_ece": comparison["v3.0.0-shadow"]["ece"],
            "max_test_prob_legit": round(float(np.max(v3_cal_probs[leg_mask])), 6),
            "min_test_prob_mal": round(float(np.min(v3_cal_probs[~leg_mask])), 6),
        },
    }

    with open(os.path.join(REPORTS_DIR, "phase9_1_audit_data.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
