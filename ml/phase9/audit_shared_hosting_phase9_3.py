"""Phase 9.3 (Phase 1): Audit the 17 shared-hosting fixtures and PaaS provider counts."""

import csv
import json
import os
import sys
from collections import Counter

import joblib

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
for _p in (ML_ROOT, os.path.join(ML_ROOT, "phase9"), os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from phase9.features_v3_1 import PAAS_SUFFIXES  # noqa: E402
from phase9.train_phase9_2 import predict_v2_batch  # noqa: E402


def main():
    mal = list(csv.DictReader(open(os.path.join(REPO_ROOT, "scamshield-intelligence", "malicious", "verified_phishing_urls.csv"), encoding="utf-8")))
    unv = list(csv.DictReader(open(os.path.join(REPO_ROOT, "scamshield-intelligence", "quality", "unverified_domains.csv"), encoding="utf-8")))

    paas_mal = Counter()
    for r in mal:
        h = r["hostname"]
        for p in PAAS_SUFFIXES:
            if h == p or h.endswith("." + p):
                paas_mal[p] += 1

    paas_unv = Counter()
    for r in unv:
        h = r["hostname"]
        for p in PAAS_SUFFIXES:
            if h == p or h.endswith("." + p):
                paas_unv[p] += 1

    fx = list(csv.DictReader(open(os.path.join(REPO_ROOT, "scamshield-intelligence", "fixtures", "phase9_2_shared_hosting_fixtures.csv"), encoding="utf-8")))
    v2 = joblib.load(os.path.join(ML_ROOT, "artifacts", "url_model_url-model-v2.0.0.joblib"))
    v3 = joblib.load(os.path.join(ML_ROOT, "artifacts", "url_model_url-model-v3.0.0-shadow.joblib"))
    v31 = joblib.load(os.path.join(ML_ROOT, "artifacts", "url_model_url-model-v3.1.0-shadow.joblib"))

    urls = [r["url"] for r in fx]
    pv2 = predict_v2_batch(v2, urls)
    pv3 = v3["calibrator"].predict_proba(v3["featurizer"].transform(urls))[:, 1]
    pv31 = v31["calibrator"].predict_proba(v31["featurizer"].transform(urls))[:, 1]

    rows = []
    for r, p2, p3, p31 in zip(fx, pv2, pv3, pv31):
        rows.append({
            "url": r["url"],
            "hosting_platform": r["hosting_platform"],
            "expected_label": r["expected_label"],
            "v2_prob": round(float(p2), 4),
            "v3_prob": round(float(p3), 4),
            "v31_prob": round(float(p31), 4),
            "notes": r["notes"],
        })

    out = {
        "malicious_paas_counts": dict(paas_mal),
        "quarantined_unverified_paas_counts": dict(paas_unv),
        "fixtures_17": rows,
    }
    with open(os.path.join(ML_ROOT, "reports", "phase9_3_audit_17.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("Malicious PaaS:", dict(paas_mal))
    print("Quarantined Unverified PaaS:", dict(paas_unv))
    for item in rows:
        print(f"{item['expected_label']:20s} | {item['hosting_platform']:14s} | v2={item['v2_prob']:.4f} v3={item['v3_prob']:.4f} v31={item['v31_prob']:.4f} | {item['url']}")


if __name__ == "__main__":
    main()
