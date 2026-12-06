"""
ScamShield Phase 9.4 — Large-Scale Independent Validation & Shadow Readiness Audit.
Strictly separates real-world snapshot observations from controlled synthetic fixtures.
"""

import csv
import json
import os
import sys
from collections import Counter, defaultdict
from typing import Any, Dict, List

import joblib
import numpy as np
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import GroupShuffleSplit

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
for _p in (ML_ROOT, os.path.join(ML_ROOT, "phase9"), os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from build_intelligence_dataset import canonicalize_url  # noqa: E402
from phase9.features_v3_1 import PAAS_SUFFIXES  # noqa: E402
from phase9.train_phase9_2 import predict_v2_batch  # noqa: E402
from train_and_evaluate_phase9 import compute_metrics, load_intelligence_records, wilson_ci  # noqa: E402

ARTIFACTS_DIR = os.path.join(ML_ROOT, "artifacts")
REPORTS_DIR = os.path.join(ML_ROOT, "reports")


def get_paas_provider(host: str) -> str:
    for p in PAAS_SUFFIXES:
        if host == p or host.endswith("." + p):
            return p
    return "non_paas"


def main():
    # 1. Reconstruct v3.2.0 train/cal/test domains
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

    shared_train_path = os.path.join(REPO_ROOT, "scamshield-intelligence", "shared_hosting", "shared_hosting_dataset.csv")
    shared_train_hosts = {
        r["hostname"] for r in csv.DictReader(open(shared_train_path, encoding="utf-8"))
        if r["label"] == "CONFIRMED_LEGITIMATE"
    }
    train_cal_domains = set(groups[train_idx]) | set(groups[cal_idx])

    # 2. Inventory real PaaS URLs in test_idx + new_independent_paas_eval
    test_records = [records[i] for i in test_idx]
    real_mal_paas_in_test = [
        r for r in test_records
        if r["label"] == "CONFIRMED_MALICIOUS" and get_paas_provider(r["hostname"]) != "non_paas"
    ]
    paas_eval_16 = list(csv.DictReader(open(os.path.join(REPO_ROOT, "scamshield-intelligence", "shared_hosting", "new_independent_paas_eval.csv"), encoding="utf-8")))
    real_legit_paas_available = [r for r in paas_eval_16 if r["label"] == "CONFIRMED_LEGITIMATE" and r["hostname"] not in shared_train_hosts]

    # Check additional unseen real non-PaaS legitimate domains across local splits
    unseen_non_paas_domains = set()
    for p in (
        os.path.join(ML_ROOT, "datasets", "splits_v5_1", "website_test.json"),
        os.path.join(ML_ROOT, "datasets", "splits_v2", "url_test.json"),
    ):
        if os.path.exists(p):
            d = json.load(open(p, encoding="utf-8"))
            for s in d.get("samples", []):
                if s.get("label") == "legitimate" and s.get("url"):
                    _, host, reg = canonicalize_url(s["url"])
                    if reg not in train_cal_domains and get_paas_provider(host) == "non_paas":
                        unseen_non_paas_domains.add(reg)
    legit_test_domains = {r["registrable_domain"] for r in test_records if r["label"] != "CONFIRMED_MALICIOUS"}

    # 3. Load all 4 models
    v2 = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v2.0.0.joblib"))
    v3 = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.0.0-shadow.joblib"))
    v31 = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.1.0-shadow.joblib"))
    v32 = joblib.load(os.path.join(ARTIFACTS_DIR, "url_model_url-model-v3.2.0-shadow.joblib"))

    def score_all(u_list: List[str]) -> Dict[str, np.ndarray]:
        return {
            "v2.0.0": predict_v2_batch(v2, u_list),
            "v3.0.0-shadow": v3["calibrator"].predict_proba(v3["featurizer"].transform(u_list))[:, 1],
            "v3.1.0-shadow": v31["calibrator"].predict_proba(v31["featurizer"].transform(u_list))[:, 1],
            "v3.2.0-shadow": v32["calibrator"].predict_proba(v32["featurizer"].transform(u_list))[:, 1],
        }

    # 4. Phase 3: Recheck all 5 v3.2.0-shadow false negatives on test_idx
    test_scores = score_all(urls[test_idx].tolist())
    v32_fns = []
    for i, r in enumerate(test_records):
        if r["label"] == "CONFIRMED_MALICIOUS" and test_scores["v3.2.0-shadow"][i] < 0.50:
            v32_fns.append({
                "url": r["url"],
                "registrable_domain": r["registrable_domain"],
                "source": r["evidence_source"],
                "v2.0.0": round(float(test_scores["v2.0.0"][i]), 4),
                "v3.0.0-shadow": round(float(test_scores["v3.0.0-shadow"][i]), 4),
                "v3.1.0-shadow": round(float(test_scores["v3.1.0-shadow"][i]), 4),
                "v3.2.0-shadow": round(float(test_scores["v3.2.0-shadow"][i]), 4),
            })

    # 5. Phase 4: Provider-neutrality controlled probe (identical tenant names across 6 providers)
    providers = ["vercel.app", "framer.website", "github.io", "netlify.app", "pages.dev", "web.app"]
    benign_tenants = ["developer-docs", "engineering-blog", "product-changelog"]
    mal_tenants = ["paypal-verify-login", "microsoft-security-alert", "chase-account-unlock"]

    neutrality_benign = {}
    neutrality_mal = {}
    for prov in providers:
        b_urls = [f"https://{t}.{prov}/" for t in benign_tenants]
        m_urls = [f"https://{t}.{prov}/login" for t in mal_tenants]
        bs = score_all(b_urls)
        ms = score_all(m_urls)
        neutrality_benign[prov] = {m: {"fp": int(np.sum(bs[m] >= 0.50)), "max_prob": round(float(np.max(bs[m])), 4)} for m in bs}
        neutrality_mal[prov] = {m: {"fn": int(np.sum(ms[m] < 0.50)), "min_prob": round(float(np.min(ms[m])), 4)} for m in ms}

    # 6. Phase 5: Cluster-aware domain-level & URL-level stats across all 4 models on untouched test (n=1,957)
    domain_level_stats = {}
    for m, probs in test_scores.items():
        dom_legit = defaultdict(list)
        dom_mal = defaultdict(list)
        for r, p in zip(test_records, probs):
            if r["label"] == "CONFIRMED_MALICIOUS":
                dom_mal[r["registrable_domain"]].append(float(p))
            else:
                dom_legit[r["registrable_domain"]].append(float(p))
        fp_dom = sum(1 for ps in dom_legit.values() if max(ps) >= 0.50)
        fn_dom = sum(1 for ps in dom_mal.values() if max(ps) < 0.50)
        n_l = len(dom_legit)
        n_m = len(dom_mal)
        l_lo, l_hi = wilson_ci(fp_dom, n_l)
        m_lo, m_hi = wilson_ci(fn_dom, n_m)
        domain_level_stats[m] = {
            "n_legit_domains": n_l,
            "fp_domains": fp_dom,
            "domain_fpr": round(fp_dom / n_l, 6),
            "domain_fpr_95_ci": [round(l_lo, 6), round(l_hi, 6)],
            "n_mal_domains": n_m,
            "fn_domains": fn_dom,
            "domain_fnr": round(fn_dom / n_m, 6),
            "domain_fnr_95_ci": [round(m_lo, 6), round(m_hi, 6)],
        }

    # Per-provider performance on real malicious PaaS URLs in untouched test
    real_paas_mal_urls = [r["url"] for r in real_mal_paas_in_test]
    real_paas_mal_scores = score_all(real_paas_mal_urls) if real_paas_mal_urls else {}
    mal_paas_by_prov = defaultdict(lambda: {"n": 0, "v2_fn": 0, "v3_fn": 0, "v31_fn": 0, "v32_fn": 0})
    for idx_r, r in enumerate(real_mal_paas_in_test):
        prov = get_paas_provider(r["hostname"])
        mal_paas_by_prov[prov]["n"] += 1
        if real_paas_mal_scores["v2.0.0"][idx_r] < 0.50:
            mal_paas_by_prov[prov]["v2_fn"] += 1
        if real_paas_mal_scores["v3.0.0-shadow"][idx_r] < 0.50:
            mal_paas_by_prov[prov]["v3_fn"] += 1
        if real_paas_mal_scores["v3.1.0-shadow"][idx_r] < 0.50:
            mal_paas_by_prov[prov]["v31_fn"] += 1
        if real_paas_mal_scores["v3.2.0-shadow"][idx_r] < 0.50:
            mal_paas_by_prov[prov]["v32_fn"] += 1

    url_level_stats = {m: compute_metrics(y[test_idx], probs, 0.50) for m, probs in test_scores.items()}

    out = {
        "inventory": {
            "real_legit_paas_heldout_count": len(real_legit_paas_available),
            "real_mal_paas_in_test_count": len(real_mal_paas_in_test),
            "legit_test_domains_count": len(legit_test_domains),
            "additional_unseen_non_paas_domains": len(unseen_non_paas_domains),
            "total_unseen_legit_domains_available": len(legit_test_domains | unseen_non_paas_domains),
        },
        "v32_false_negatives_on_test": v32_fns,
        "provider_neutrality_benign": neutrality_benign,
        "provider_neutrality_malicious": neutrality_mal,
        "url_level_stats_n1957": url_level_stats,
        "domain_level_stats_n1957": domain_level_stats,
        "real_mal_paas_by_provider_in_test": dict(mal_paas_by_prov),
    }

    with open(os.path.join(REPORTS_DIR, "phase9_4_audit_data.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    print("INVENTORY:", out["inventory"])
    print("V3.2 FNs:", v32_fns)
    print("DOMAIN LEVEL STATS:", json.dumps(domain_level_stats, indent=2))
    print("REAL MAL PAAS BY PROVIDER:", dict(mal_paas_by_prov))
    print("NEUTRALITY BENIGN (v3.2.0 FP count):", {p: d["v3.2.0-shadow"] for p, d in neutrality_benign.items()})
    print("NEUTRALITY MAL (v3.2.0 FN count):", {p: d["v3.2.0-shadow"] for p, d in neutrality_mal.items()})


if __name__ == "__main__":
    main()
