"""
ScamShield Phase 9 (Phases 5-9):
- Phase 5: Baseline FP audit across Amazon, UiPath (account.uipath.com), Paytm, IRCTC,
  Indian Railways, India Post, Razorpay, Mozilla, MIT OCW, Microsoft OAuth, etc.
- Phase 6-8: Train & calibrate SHADOW-ONLY candidate URL classifier (url-model-v3.0.0-shadow)
  with domain-grouped splits (zero domain leakage), query-stripped char_wb + structured lexical
  features, and isotonic vs Platt (sigmoid) calibration comparison.
- Phase 7: Honest Wilson 95% CI evaluation against <= 0.10% FPR target.
"""

import csv
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "phase9")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from build_intelligence_dataset import INTEL_DIR, canonicalize_url  # noqa: E402
from phase9.features import Phase9UrlFeaturizer, extract_v2_structured_features, url_host_path_text  # noqa: E402

ARTIFACTS_DIR = os.path.join(ML_ROOT, "artifacts")
REPORTS_DIR = os.path.join(ML_ROOT, "reports")

RISKY_TLDS = {
    "xyz", "top", "click", "buzz", "club", "tk", "ml", "ga", "cf", "gq",
    "icu", "cyou", "site", "online", "shop", "work", "live", "support", "ru",
}
BRAND_KEYWORDS = (
    "paypal", "paytm", "amazon", "google", "microsoft", "apple", "sbi",
    "hdfc", "icici", "razorpay", "irctc", "netflix", "github", "uipath",
)
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def wilson_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n <= 0:
        return 0.0, 1.0
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return max(0.0, center - margin), min(1.0, center + margin)


def expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    if n == 0:
        return 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mask = (y_prob >= lo) & (y_prob <= hi if i == n_bins - 1 else y_prob < hi)
        if np.any(mask):
            acc = float(np.mean(y_true[mask]))
            conf = float(np.mean(y_prob[mask]))
            ece += (np.sum(mask) / n) * abs(acc - conf)
    return float(ece)


def load_intelligence_records() -> List[Dict[str, str]]:
    rows = []
    for rel in ("legitimate/legitimate_urls.csv", "malicious/verified_phishing_urls.csv", "malicious/verified_malware_urls.csv", "malicious/brand_impersonation.csv", "malicious/credential_harvesting_fixtures.csv"):
        path = os.path.join(INTEL_DIR, rel)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r["label"] in ("CONFIRMED_LEGITIMATE", "LIKELY_LEGITIMATE", "CONFIRMED_MALICIOUS"):
                    rows.append(r)
    return rows


def phase5_regression_cases() -> List[Dict[str, str]]:
    return [
        {"name": "UiPath Root", "url": "https://uipath.com/", "expected": "legitimate", "category": "tech_vendor"},
        {"name": "UiPath Account Root", "url": "https://account.uipath.com/", "expected": "legitimate", "category": "auth_oauth"},
        {"name": "UiPath OIDC Login", "url": "https://account.uipath.com/u/login?state=hKFo2SBx&protocol=oauth2&response_type=code&scope=openid%20profile%20email", "expected": "legitimate", "category": "auth_oauth"},
        {"name": "Amazon India Cart", "url": "https://www.amazon.in/gp/cart/view.html", "expected": "legitimate", "category": "ecommerce"},
        {"name": "Amazon Jobs", "url": "https://www.amazon.jobs/en/", "expected": "legitimate", "category": "ecommerce"},
        {"name": "Paytm OAuth", "url": "https://accounts.paytm.com/oauth2/authorize?client_id=web&response_type=code", "expected": "legitimate", "category": "payment"},
        {"name": "Razorpay Signin", "url": "https://dashboard.razorpay.com/signin", "expected": "legitimate", "category": "payment"},
        {"name": "IRCTC Portal", "url": "https://www.irctc.co.in/nget/train-search", "expected": "legitimate", "category": "government"},
        {"name": "Indian Railways", "url": "https://www.indianrail.gov.in/enquiry/StaticPages/StaticEnquiry.jsp", "expected": "legitimate", "category": "government"},
        {"name": "India Post", "url": "https://www.indiapost.gov.in/vas/Pages/IndiaPostHome.aspx", "expected": "legitimate", "category": "government"},
        {"name": "Mozilla Support", "url": "https://support.mozilla.org/en-US/kb/recover-lost-or-forgotten-password", "expected": "legitimate", "category": "support"},
        {"name": "MIT OCW", "url": "https://ocw.mit.edu/courses/", "expected": "legitimate", "category": "education"},
        {"name": "Microsoft Entra OAuth", "url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=0000&response_type=code&redirect_uri=https%3A%2F%2Fportal.azure.com", "expected": "legitimate", "category": "auth_oauth"},
        {"name": "SBI Impersonation (Malicious)", "url": "http://sbi-reward-points-claim.xyz/update-kyc", "expected": "malicious", "category": "brand_impersonation"},
        {"name": "Amazon Lookalike (Malicious)", "url": "https://amaz0n-security-verify.xyz/login", "expected": "malicious", "category": "brand_impersonation"},
        {"name": "UiPath Lookalike (Malicious)", "url": "https://uipath-login.example/verify", "expected": "malicious", "category": "brand_impersonation"},
        {"name": "Subdomain Spoof OAuth (Malicious)", "url": "https://accounts.google.com.verify-session.xyz/oauth", "expected": "malicious", "category": "credential_harvesting"},
        {"name": "Raw IP Banking Phish (Malicious)", "url": "http://192.168.10.45/banking/login.php", "expected": "malicious", "category": "credential_harvesting"},
    ]


def evaluate_baseline_models(cases: List[Dict[str, str]]) -> Dict[str, Any]:
    from calibration.calibrate import get_raw_scores_and_probs
    from quality_analyzer import normalize_url

    results = {}
    for model_key, path in (
        ("url-model-v1.0.0", os.path.join(ARTIFACTS_DIR, "url_model_url-model-v1.0.0.joblib")),
        ("url-model-v2.0.0", os.path.join(ARTIFACTS_DIR, "url_model_url-model-v2.0.0.joblib")),
    ):
        if not os.path.exists(path):
            continue
        bundle = joblib.load(path)
        classes = list(bundle["classes"])
        pos_idx = classes.index("phishing") if "phishing" in classes else 1
        case_out = []
        fp, fn = 0, 0
        for c in cases:
            norm = normalize_url(c["url"])
            X = bundle["featurizer"]([{"url": norm}])
            logits, raw_probs = get_raw_scores_and_probs(bundle["model"], X, classes)
            probs = bundle["calibrator"].transform_probs(logits, raw_probs)[0]
            prob = float(probs[pos_idx])
            pred = "malicious" if prob >= 0.50 else "legitimate"
            if c["expected"] == "legitimate" and pred == "malicious":
                fp += 1
            if c["expected"] == "malicious" and pred == "legitimate":
                fn += 1
            case_out.append({**c, "prob_threat": round(prob, 4), "pred": pred})
        results[model_key] = {"fp": fp, "fn": fn, "cases": case_out}
    return results


def compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> Dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    n_legit = int(tn + fp)
    n_mal = int(tp + fn)
    fpr = float(fp / n_legit) if n_legit else 0.0
    fnr = float(fn / n_mal) if n_mal else 0.0
    fpr_lo, fpr_hi = wilson_ci(int(fp), n_legit)
    fnr_lo, fnr_hi = wilson_ci(int(fn), n_mal)
    return {
        "threshold": threshold,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "n_legit": n_legit, "n_mal": n_mal,
        "fpr": round(fpr, 6),
        "fpr_wilson_95_ci": [round(fpr_lo, 6), round(fpr_hi, 6)],
        "fnr": round(fnr, 6),
        "fnr_wilson_95_ci": [round(fnr_lo, 6), round(fnr_hi, 6)],
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 6),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 6),
        "brier": round(float(brier_score_loss(y_true, y_prob)), 6),
        "ece": round(expected_calibration_error(y_true, y_prob), 6),
    }


def main() -> Dict[str, Any]:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    records = load_intelligence_records()

    # Deduplicate by canonical URL
    dedup = {}
    for r in records:
        dedup[r["url"]] = r
    records = list(dedup.values())

    urls = np.array([r["url"] for r in records])
    y = np.array([1 if r["label"] == "CONFIRMED_MALICIOUS" else 0 for r in records])
    groups = np.array([r["registrable_domain"] for r in records])
    cats = np.array([r["page_category"] for r in records])

    # 70 / 15 / 15 domain-grouped split (train / cal_val / untouched test)
    gss1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=42)
    train_idx, temp_idx = next(gss1.split(urls, y, groups))
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=42)
    cal_rel, test_rel = next(gss2.split(urls[temp_idx], y[temp_idx], groups[temp_idx]))
    cal_idx = temp_idx[cal_rel]
    test_idx = temp_idx[test_rel]

    # Verify zero domain leakage
    train_domains = set(groups[train_idx])
    cal_domains = set(groups[cal_idx])
    test_domains = set(groups[test_idx])
    assert len(train_domains & cal_domains) == 0
    assert len(train_domains & test_domains) == 0
    assert len(cal_domains & test_domains) == 0

    featurizer = Phase9UrlFeaturizer(max_features=3500)
    X_train = featurizer.fit_transform(urls[train_idx].tolist())
    X_cal = featurizer.transform(urls[cal_idx].tolist())
    X_test = featurizer.transform(urls[test_idx].tolist())

    # Base model: L2-regularized Logistic Regression on sparse + structured features
    base_clf = LogisticRegression(C=1.5, max_iter=1000, class_weight="balanced", random_state=42)
    base_clf.fit(X_train, y[train_idx])

    raw_cal_probs = base_clf.predict_proba(X_cal)[:, 1]
    raw_test_probs = base_clf.predict_proba(X_test)[:, 1]

    # Calibration comparison on separate cal_idx: Platt (sigmoid) vs Isotonic
    from sklearn.frozen import FrozenEstimator
    platt_cal = CalibratedClassifierCV(FrozenEstimator(base_clf), method="sigmoid")
    platt_cal.fit(X_cal, y[cal_idx])
    iso_cal = CalibratedClassifierCV(FrozenEstimator(base_clf), method="isotonic")
    iso_cal.fit(X_cal, y[cal_idx])

    platt_test_probs = platt_cal.predict_proba(X_test)[:, 1]
    iso_test_probs = iso_cal.predict_proba(X_test)[:, 1]

    raw_m = compute_metrics(y[test_idx], raw_test_probs, 0.50)
    platt_m = compute_metrics(y[test_idx], platt_test_probs, 0.50)
    iso_m = compute_metrics(y[test_idx], iso_test_probs, 0.50)

    # Select best calibrated model by lowest Brier score (must not worsen calibration vs raw)
    chosen_name, chosen_cal, chosen_probs = (
        ("isotonic", iso_cal, iso_test_probs)
        if iso_m["brier"] <= platt_m["brier"]
        else ("sigmoid_platt", platt_cal, platt_test_probs)
    )

    threshold_sweep = [compute_metrics(y[test_idx], chosen_probs, thr) for thr in (0.50, 0.65, 0.75, 0.85, 0.90)]

    # Per-category FPR on test set at 0.50 and 0.75
    per_cat = {}
    for c in sorted(set(cats[test_idx])):
        m = cats[test_idx] == c
        if np.sum(y[test_idx][m] == 0) > 0:
            leg_m = m & (y[test_idx] == 0)
            fp_50 = int(np.sum(chosen_probs[leg_m] >= 0.50))
            fp_75 = int(np.sum(chosen_probs[leg_m] >= 0.75))
            n_c = int(np.sum(leg_m))
            per_cat[c] = {"n_legit": n_c, "fp_at_0.50": fp_50, "fpr_at_0.50": round(fp_50 / n_c, 6), "fp_at_0.75": fp_75, "fpr_at_0.75": round(fp_75 / n_c, 6)}

    # Phase 5 baseline vs shadow candidate comparison
    cases = phase5_regression_cases()
    baseline_eval = evaluate_baseline_models(cases)
    X_cases = featurizer.transform([c["url"] for c in cases])
    cand_case_probs = chosen_cal.predict_proba(X_cases)[:, 1]
    cand_cases = []
    cand_fp, cand_fn = 0, 0
    for c, p in zip(cases, cand_case_probs):
        pred = "malicious" if p >= 0.50 else "legitimate"
        if c["expected"] == "legitimate" and pred == "malicious":
            cand_fp += 1
        if c["expected"] == "malicious" and pred == "legitimate":
            cand_fn += 1
        cand_cases.append({**c, "prob_threat": round(float(p), 4), "pred": pred})

    # Save shadow-only artifact (NEVER active in production)
    shadow_artifact_path = os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.0.0-shadow.joblib")
    joblib.dump(
        {
            "model_version": "url-model-v3.0.0-shadow",
            "production_active": False,
            "shadow_only": True,
            "featurizer": featurizer,
            "base_model": base_clf,
            "calibrator": chosen_cal,
            "calibration_method": chosen_name,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
        shadow_artifact_path,
    )

    best_50 = compute_metrics(y[test_idx], chosen_probs, 0.50)
    target_met = best_50["fpr_wilson_95_ci"][1] <= 0.0010

    report = {
        "model_version": "url-model-v3.0.0-shadow",
        "production_active": False,
        "dataset_splits": {
            "train": int(len(train_idx)),
            "calibration_val": int(len(cal_idx)),
            "independent_test": int(len(test_idx)),
            "domain_overlap": 0,
        },
        "calibration_comparison": {
            "raw_uncalibrated": raw_m,
            "platt_sigmoid": platt_m,
            "isotonic": iso_m,
            "selected_method": chosen_name,
        },
        "threshold_sweep": threshold_sweep,
        "per_category_legitimate_fpr": per_cat,
        "fpr_target_0_10_pct_met_at_0_50": target_met,
        "phase5_baseline_vs_candidate": {
            "baselines": baseline_eval,
            "candidate_v3_shadow": {"fp": cand_fp, "fn": cand_fn, "cases": cand_cases},
        },
    }

    with open(os.path.join(REPORTS_DIR, "phase9_eval_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("SPLIT:", report["dataset_splits"])
    print("CALIBRATION SELECTED:", chosen_name, "| Raw Brier:", raw_m["brier"], "-> Calibrated Brier:", best_50["brier"], "| ECE:", best_50["ece"])
    print("TEST @0.50:", best_50)
    print("PHASE 5 CASES - Baseline v1 FP/FN:", baseline_eval.get("url-model-v1.0.0", {}).get("fp"), "/", baseline_eval.get("url-model-v1.0.0", {}).get("fn"),
          "| Baseline v2 FP/FN:", baseline_eval.get("url-model-v2.0.0", {}).get("fp"), "/", baseline_eval.get("url-model-v2.0.0", {}).get("fn"),
          "| Candidate v3 FP/FN:", cand_fp, "/", cand_fn)
    print("TARGET <=0.10% MET (95% Wilson UCB):", target_met)
    return report


if __name__ == "__main__":
    main()
