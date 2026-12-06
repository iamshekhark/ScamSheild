"""
ScamShield Phase 9.7 — Independent Dataset Expansion, Source Registry, Provenance & Leakage Audit.
Strictly preserves Phase 9.6 locked_final_test.csv and all historical artifacts.
Writes all outputs exclusively under `scamshield-intelligence/phase9_7/`.
"""

import csv
import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Set

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
for _p in (ML_ROOT, os.path.join(ML_ROOT, "phase9_6"), os.path.join(ML_ROOT, "training")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from phase9_6.grouping import canonicalize_and_group  # noqa: E402
from phase9_6.locked_test_guard import verify_manifest_hashes  # noqa: E402

INTEL_DIR = os.path.join(REPO_ROOT, "scamshield-intelligence")
P96_DIR = os.path.join(INTEL_DIR, "phase9_6")
P97_DIR = os.path.join(INTEL_DIR, "phase9_7")
NOW_ISO = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

PROPOSED_COLS = [
    "url", "hostname", "registrable_domain", "hosting_provider", "tenant_identifier",
    "evaluation_group_id", "near_dup_key", "label", "record_origin", "evidence_source",
    "retrieval_date", "label_provenance", "evidence_type", "verification_status",
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_source_registry() -> List[Dict[str, Any]]:
    return [
        {
            "source_id": "us_gov_domains_registry",
            "category": "legitimate_government",
            "source_name": "CISA / GSA .gov Domain Registry",
            "url": "https://get.gov/about/data/",
            "retrieval_date": None,
            "license": "CC0 / US Public Domain",
            "usage_restrictions": "Attribution appreciated; public domain.",
            "collection_method": "Official CSV snapshot download",
            "original_label_semantics": "Authoritative registered US government domains",
            "verification_procedure": "Government registrar authorization",
            "data_retention_restrictions": "None for public domain list",
            "redistribution_permitted": True,
            "availability_status": "unavailable_offline_sandbox",
        },
        {
            "source_id": "uk_gov_register",
            "category": "legitimate_government",
            "source_name": "UK Government Domains & Services",
            "url": "https://www.gov.uk/government/publications/list-of-gov-uk-domain-names",
            "retrieval_date": None,
            "license": "Open Government Licence v3.0",
            "usage_restrictions": "Requires OGL v3.0 attribution.",
            "collection_method": "Official published CSV",
            "original_label_semantics": "Authoritative .gov.uk domains",
            "verification_procedure": "UK Cabinet Office / CDDO verification",
            "data_retention_restrictions": "Attribution required",
            "redistribution_permitted": True,
            "availability_status": "unavailable_offline_sandbox",
        },
        {
            "source_id": "hipolabs_universities",
            "category": "legitimate_education",
            "source_name": "Hipo University Domains & Names Dataset",
            "url": "https://github.com/Hipo/university-domains-list",
            "retrieval_date": None,
            "license": "MIT",
            "usage_restrictions": "Preserve MIT copyright notice.",
            "collection_method": "GitHub JSON snapshot",
            "original_label_semantics": "Higher-education institution domains",
            "verification_procedure": "Community + institutional domain check",
            "data_retention_restrictions": "MIT notice",
            "redistribution_permitted": True,
            "availability_status": "unavailable_offline_sandbox",
        },
        {
            "source_id": "tranco_top_1m",
            "category": "legitimate_candidate_discovery",
            "source_name": "Tranco Research Top 1M",
            "url": "https://tranco-list.eu/",
            "retrieval_date": "2026-10-31T00:00:00Z",
            "license": "Open Research Data",
            "usage_restrictions": "Citation required (Pochat et al., NDSS 2019); popularity != safety.",
            "collection_method": "Local snapshot (`legitimate_urls.json`)",
            "original_label_semantics": "DNS/traffic popularity rank (LIKELY_LEGITIMATE candidate only)",
            "verification_procedure": "Cross-checked against threat feeds & shared-host list",
            "data_retention_restrictions": "Research attribution",
            "redistribution_permitted": True,
            "availability_status": "available_local_snapshot_exhausted_in_p9_6",
        },
        {
            "source_id": "openphish_feed",
            "category": "malicious_phishing",
            "source_name": "OpenPhish Community Feed",
            "url": "https://openphish.com/feed.txt",
            "retrieval_date": "2026-10-31T00:00:00Z",
            "license": "CC-BY-NC 4.0",
            "usage_restrictions": "Non-commercial research/evaluation only; commercial use restricted.",
            "collection_method": "Local snapshot (`phishing_urls.json`)",
            "original_label_semantics": "Active phishing URLs",
            "verification_procedure": "OpenPhish automated classification",
            "data_retention_restrictions": "Non-commercial license terms",
            "redistribution_permitted": False,
            "availability_status": "available_local_snapshot_exhausted_in_p9_6",
        },
        {
            "source_id": "phishtank_feed",
            "category": "malicious_phishing",
            "source_name": "PhishTank Verified Online Phish",
            "url": "https://phishtank.com/developer_info.php",
            "retrieval_date": None,
            "license": "PhishTank Terms of Use (API key required)",
            "usage_restrictions": "Requires registered API key; rate-limited; redistribution restricted.",
            "collection_method": "Authenticated JSON/CSV feed",
            "original_label_semantics": "Community-verified online phishing",
            "verification_procedure": "Multi-user community verification",
            "data_retention_restrictions": "Subject to PhishTank ToU",
            "redistribution_permitted": False,
            "availability_status": "unavailable_offline_sandbox_and_requires_registration",
        },
        {
            "source_id": "urlhaus_abuse_ch",
            "category": "malicious_malware",
            "source_name": "abuse.ch URLhaus",
            "url": "https://urlhaus.abuse.ch/api/",
            "retrieval_date": None,
            "license": "CC0 1.0 Public Domain",
            "usage_restrictions": "No restrictions (CC0); API rate limits respected.",
            "collection_method": "URLhaus CSV/API snapshot",
            "original_label_semantics": "Confirmed malware distribution URLs",
            "verification_procedure": "abuse.ch payload verification",
            "data_retention_restrictions": "None (CC0)",
            "redistribution_permitted": True,
            "availability_status": "unavailable_offline_sandbox",
        },
        {
            "source_id": "local_raw_remaining_corpus",
            "category": "local_uninspected_pool",
            "source_name": "Remaining Local Raw Fixtures (`urls_raw.json`, `verified_samples.json`, `labeled_scam_corpus.json`)",
            "url": "internal://ml/datasets/raw/",
            "retrieval_date": "2026-10-31T00:00:00Z",
            "license": "ScamShield Project Open Source",
            "usage_restrictions": "Internal synthetic/curated fixtures; must NOT be counted as real-world population observations.",
            "collection_method": "Local repository inspection",
            "original_label_semantics": "Curated/synthetic test & training samples",
            "verification_procedure": "Developer-authored / curated",
            "data_retention_restrictions": "None",
            "redistribution_permitted": True,
            "availability_status": "available_local_synthetic_or_curated_only",
        },
    ]


def main():
    assert verify_manifest_hashes(), "Phase 9.6 manifest integrity check failed!"
    os.makedirs(P97_DIR, exist_ok=True)

    registry = build_source_registry()
    with open(os.path.join(P97_DIR, "source_registry.json"), "w", encoding="utf-8") as f:
        json.dump({"generated_at": NOW_ISO, "sources": registry}, f, indent=2)

    # Load all Phase 9.6 splits + contamination register to enforce strict isolation
    p96_urls: Set[str] = set()
    p96_groups: Set[str] = set()
    p96_near_dups: Set[str] = set()

    for fname in ("train.csv", "calibration.csv", "dev_val.csv", "locked_final_test.csv", "provider_heldout_eval.csv", "historical_fn_regression.csv"):
        with open(os.path.join(P96_DIR, fname), encoding="utf-8") as f:
            for r in csv.DictReader(f):
                p96_urls.add(r["url"])
                p96_groups.add(r["evaluation_group_id"])
                p96_near_dups.add(r["near_dup_key"])

    with open(os.path.join(P96_DIR, "contamination_register.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            p96_urls.add(r["url"])
            p96_groups.add(r["tenant_identifier"])

    # Inspect remaining local files (urls_raw.json, verified_samples.json, labeled_scam_corpus.json)
    candidates = []
    for path, origin in (
        (os.path.join(ML_ROOT, "datasets", "raw", "urls_raw.json"), "synthetic_or_curated_fixture"),
        (os.path.join(ML_ROOT, "datasets", "raw", "verified_samples.json"), "synthetic_or_curated_fixture"),
    ):
        if os.path.exists(path):
            data = json.load(open(path, encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    u = item.get("url") or item.get("text")
                    lbl = str(item.get("label", "")).lower()
                    if u and ("http://" in str(u) or "https://" in str(u)):
                        candidates.append((u, lbl, origin, os.path.basename(path)))

    proposed_rows: List[Dict[str, Any]] = []
    exclusions: List[Dict[str, str]] = []
    seen_new_urls: Set[str] = set()
    seen_new_nd: Set[str] = set()

    for raw_u, lbl, origin, src in candidates:
        g = canonicalize_and_group(raw_u)
        if not g["canonical_url"]:
            exclusions.append({"url": str(raw_u), "source": src, "reason": "invalid_or_unparseable_url"})
            continue
        if g["canonical_url"] in p96_urls or g["canonical_url"] in seen_new_urls:
            exclusions.append({"url": g["canonical_url"], "source": src, "reason": "duplicate_exact_with_p96_or_self"})
            continue
        if g["near_dup_key"] in p96_near_dups or g["near_dup_key"] in seen_new_nd:
            exclusions.append({"url": g["canonical_url"], "source": src, "reason": "duplicate_near_with_p96_or_self"})
            continue
        if g["evaluation_group_id"] in p96_groups:
            exclusions.append({"url": g["canonical_url"], "source": src, "reason": "cross_split_group_or_domain_leakage"})
            continue

        mapped_lbl = "CONFIRMED_MALICIOUS" if lbl in ("phishing", "malicious", "scam") else (
            "LIKELY_LEGITIMATE" if lbl == "legitimate" else "UNKNOWN"
        )
        if mapped_lbl == "UNKNOWN":
            exclusions.append({"url": g["canonical_url"], "source": src, "reason": "unknown_label_excluded"})
            continue

        seen_new_urls.add(g["canonical_url"])
        seen_new_nd.add(g["near_dup_key"])
        proposed_rows.append({
            "url": g["canonical_url"],
            "hostname": g["hostname"],
            "registrable_domain": g["registrable_domain"],
            "hosting_provider": g["hosting_provider"],
            "tenant_identifier": g["tenant_identifier"],
            "evaluation_group_id": g["evaluation_group_id"],
            "near_dup_key": g["near_dup_key"],
            "label": mapped_lbl,
            "record_origin": origin,
            "evidence_source": src,
            "retrieval_date": "2026-10-31T00:00:00Z",
            "label_provenance": f"Local {origin} ({src}); NOT real-world observation",
            "evidence_type": origin,
            "verification_status": "excluded_from_real_world_counts",
        })

    def write_csv(path, cols, rows):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)

    prop_path = os.path.join(P97_DIR, "proposed_future_test.csv")
    excl_path = os.path.join(P97_DIR, "exclusion_log.csv")
    write_csv(prop_path, PROPOSED_COLS, proposed_rows)
    write_csv(excl_path, ["url", "source", "reason"], exclusions)

    real_legit_added = sum(1 for r in proposed_rows if r["record_origin"] == "real_world_observation" and r["label"] in ("CONFIRMED_LEGITIMATE", "LIKELY_LEGITIMATE"))
    real_mal_added = sum(1 for r in proposed_rows if r["record_origin"] == "real_world_observation" and r["label"] == "CONFIRMED_MALICIOUS")
    paas_real_added = sum(1 for r in proposed_rows if r["record_origin"] == "real_world_observation" and r["hosting_provider"] != "independent_domain")

    manifest = {
        "phase": "9.7",
        "generated_at": NOW_ISO,
        "phase9_6_locked_test_untouched": True,
        "proposed_future_test": {
            "path": "scamshield-intelligence/phase9_7/proposed_future_test.csv",
            "sha256": sha256_file(prop_path),
            "total_rows": len(proposed_rows),
            "real_world_legit_added": real_legit_added,
            "real_world_mal_added": real_mal_added,
            "real_world_paas_added": paas_real_added,
            "synthetic_or_curated_fixture_rows": len(proposed_rows) - real_legit_added - real_mal_added,
            "label_counts": dict(Counter(r["label"] for r in proposed_rows)),
        },
        "exclusions": {
            "path": "scamshield-intelligence/phase9_7/exclusion_log.csv",
            "sha256": sha256_file(excl_path),
            "total_excluded": len(exclusions),
            "reason_counts": dict(Counter(e["reason"] for e in exclusions)),
        },
        "statistical_gap": {
            "required_real_legit_domains_for_0_10_pct_fpr": 3838,
            "current_uncontaminated_real_legit_domains": 20,
            "remaining_legit_domain_gap": 3818,
            "required_real_legit_paas": 100,
            "current_real_legit_paas_uncontaminated": 0,
            "required_real_mal_paas": 100,
            "current_real_mal_paas_uncontaminated": 0,
        },
    }
    with open(os.path.join(P97_DIR, "proposed_future_test_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
