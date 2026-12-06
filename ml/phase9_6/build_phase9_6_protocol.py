"""
ScamShield Phase 9.6 — Dataset Integrity Repair & Independent Evaluation Protocol Builder.
Strictly read-only with respect to all Phase 9.0-9.5 datasets, artifacts, and reports.
Writes all outputs exclusively under `scamshield-intelligence/phase9_6/`.
"""

import csv
import glob
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Set

import numpy as np
from sklearn.model_selection import GroupShuffleSplit

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
for _p in (ML_ROOT, os.path.join(ML_ROOT, "phase9"), os.path.join(ML_ROOT, "phase9_6"), os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from phase9_6.grouping import canonicalize_and_group  # noqa: E402
from train_and_evaluate_phase9 import load_intelligence_records  # noqa: E402

INTEL_DIR = os.path.join(REPO_ROOT, "scamshield-intelligence")
OUT_DIR = os.path.join(INTEL_DIR, "phase9_6")
NOW_ISO = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

SPLIT_COLUMNS = [
    "url",
    "hostname",
    "registrable_domain",
    "hosting_provider",
    "tenant_identifier",
    "evaluation_group_id",
    "near_dup_key",
    "label",
    "evidence_source",
    "retrieval_date",
    "label_provenance",
    "evidence_type",
    "verification_status",
    "duplicate_group",
]

CONTAMINATION_COLUMNS = [
    "url",
    "registrable_domain",
    "hosting_provider",
    "tenant_identifier",
    "historical_split",
    "contamination_type",
    "status",
    "notes",
]

HELD_OUT_PROVIDERS = {"netlify.app", "web.app", "firebaseapp.com"}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_inventory() -> Dict[str, Any]:
    patterns = [
        os.path.join(INTEL_DIR, "legitimate", "*"),
        os.path.join(INTEL_DIR, "malicious", "*"),
        os.path.join(INTEL_DIR, "quality", "*"),
        os.path.join(INTEL_DIR, "shared_hosting", "*"),
        os.path.join(INTEL_DIR, "fixtures", "*"),
        os.path.join(INTEL_DIR, "reports", "*"),
        os.path.join(ML_ROOT, "artifacts", "*"),
        os.path.join(ML_ROOT, "reports", "phase9*.json"),
        os.path.join(ML_ROOT, "phase9", "*.py"),
        os.path.join(REPO_ROOT, "PHASE9*.md"),
    ]
    entries = []
    seen = set()
    for pat in patterns:
        for p in sorted(glob.glob(pat)):
            if os.path.isfile(p) and p not in seen:
                seen.add(p)
                rel = os.path.relpath(p, REPO_ROOT).replace("\\", "/")
                entries.append({
                    "path": rel,
                    "bytes": os.path.getsize(p),
                    "sha256": sha256_file(p),
                })
    inv = {"generated_at": NOW_ISO, "file_count": len(entries), "files": entries}
    with open(os.path.join(OUT_DIR, "inventory_sha256.json"), "w", encoding="utf-8") as f:
        json.dump(inv, f, indent=2)
    return inv


def write_csv(path: str, cols: List[str], rows: List[Dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def enrich_row(raw_url: str, label: str, source: str, retrieval_date: str, provenance: str, ev_type: str, ver_status: str) -> Dict[str, Any]:
    g = canonicalize_and_group(raw_url)
    return {
        "url": g["canonical_url"],
        "hostname": g["hostname"],
        "registrable_domain": g["registrable_domain"],
        "hosting_provider": g["hosting_provider"],
        "tenant_identifier": g["tenant_identifier"],
        "evaluation_group_id": g["evaluation_group_id"],
        "near_dup_key": g["near_dup_key"],
        "label": label,
        "evidence_source": source,
        "retrieval_date": retrieval_date,
        "label_provenance": provenance,
        "evidence_type": ev_type,
        "verification_status": ver_status,
        "duplicate_group": g["near_dup_key"],
    }


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    inv = build_inventory()

    # 1. Reconstruct historical Phase 9 split to identify contaminated / exploratory records
    hist_records = list({r["url"]: r for r in load_intelligence_records()}.values())
    hist_urls = np.array([r["url"] for r in hist_records])
    hist_y = np.array([1 if r["label"] == "CONFIRMED_MALICIOUS" else 0 for r in hist_records])
    hist_groups = np.array([r["registrable_domain"] for r in hist_records])

    gss1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=42)
    train_idx, temp_idx = next(gss1.split(hist_urls, hist_y, hist_groups))
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=42)
    cal_rel, test_rel = next(gss2.split(hist_urls[temp_idx], hist_y[temp_idx], hist_groups[temp_idx]))
    cal_idx = temp_idx[cal_rel]
    test_idx = temp_idx[test_rel]

    historical_test_urls = {hist_records[i]["url"] for i in test_idx}
    historical_test_groups = {canonicalize_and_group(hist_records[i]["url"])["evaluation_group_id"] for i in test_idx}

    # 2. Build Contamination Register (preserving history, never deleting)
    contamination_rows: List[Dict[str, Any]] = []
    fn_feedback_urls = {
        "https://signincorrect.framer.website/",
        "https://www.slp.gdmaoka.com/",
        "https://www.wlu.gdmaoka.com/",
        "https://caixa.seuapoioempresarial.com/",
        "https://ra-krxu.vercel.app/",
    }
    for u in sorted(fn_feedback_urls):
        g = canonicalize_and_group(u)
        ctype = "train_test_domain_overlap_and_test_feedback" if "framer.website" in u else "indirect_test_set_feedback"
        contamination_rows.append({
            "url": g["canonical_url"],
            "registrable_domain": g["registrable_domain"],
            "hosting_provider": g["hosting_provider"],
            "tenant_identifier": g["tenant_identifier"],
            "historical_split": "phase9_test_idx",
            "contamination_type": ctype,
            "status": "quarantined_historical_regression_only",
            "notes": "Inspected during Phase 9.1/9.2 FN analysis; must never enter new locked_final_test",
        })

    for u, spl, ctype, note in [
        ("https://tailwindcss.com/docs/installation", "phase9_3_cal_vs_train", "train_cal_domain_overlap", "tailwindcss.com appeared in both Tranco train_idx and shared_hosting cal"),
        ("https://nuxt-content-docs.netlify.app/guide", "phase9_3_paas16", "provider_suffix_overlap", "netlify.app treated as registrable_domain in Phase 9.3"),
        ("https://creative-studio.framer.website/", "phase9_3_paas16", "provider_suffix_overlap", "framer.website overlapped train at registrable_domain level"),
    ]:
        g = canonicalize_and_group(u)
        contamination_rows.append({
            "url": g["canonical_url"],
            "registrable_domain": g["registrable_domain"],
            "hosting_provider": g["hosting_provider"],
            "tenant_identifier": g["tenant_identifier"],
            "historical_split": spl,
            "contamination_type": ctype,
            "status": "historical_exploratory_only",
            "notes": note,
        })

    # Record summary entry for the 1,957 historical test_idx set
    for i in test_idx:
        r = hist_records[i]
        if r["url"] in fn_feedback_urls:
            continue
        g = canonicalize_and_group(r["url"])
        contamination_rows.append({
            "url": g["canonical_url"],
            "registrable_domain": g["registrable_domain"],
            "hosting_provider": g["hosting_provider"],
            "tenant_identifier": g["tenant_identifier"],
            "historical_split": "phase9_test_idx_n1957",
            "contamination_type": "historical_exploratory_test_set",
            "status": "historical_exploratory_only",
            "notes": "Evaluated repeatedly in Phases 9.0-9.5; retired from locked_final_test",
        })

    write_csv(os.path.join(OUT_DIR, "contamination_register.csv"), CONTAMINATION_COLUMNS, contamination_rows)

    # 3. Historical FN Regression Set (Section 7)
    fn_regression_rows = [
        enrich_row(
            "https://signincorrect.framer.website/",
            "CONFIRMED_MALICIOUS",
            "openphish_feed",
            "2026-10-31T00:00:00Z",
            "Active threat feed match (Phase 9.5 FN #1)",
            "threat_feed_url",
            "historical_regression_preserved",
        ),
        enrich_row(
            "https://caixa.seuapoioempresarial.com/",
            "CONFIRMED_MALICIOUS",
            "openphish_feed",
            "2026-10-31T00:00:00Z",
            "Active threat feed match (Phase 9.5 FN #2)",
            "threat_feed_url",
            "historical_regression_preserved",
        ),
    ]
    write_csv(os.path.join(OUT_DIR, "historical_fn_regression.csv"), SPLIT_COLUMNS, fn_regression_rows)

    # 4. Assemble clean pool for new Phase 9.6 splits (excluding UNKNOWN, CONFLICTING_EVIDENCE, and retired historical test_idx)
    clean_pool: List[Dict[str, Any]] = []
    seen_urls: Set[str] = set()
    seen_near_dups: Set[str] = set()

    for i in list(train_idx) + list(cal_idx):
        r = hist_records[i]
        row = enrich_row(
            r["url"],
            r["label"],
            r["evidence_source"],
            r.get("collection_timestamp", "2026-10-31T00:00:00Z"),
            r.get("domain_ownership_evidence", r["evidence_source"]),
            "curated_institutional" if r["label"] == "CONFIRMED_LEGITIMATE" else ("tranco_ranking" if r["label"] == "LIKELY_LEGITIMATE" else "threat_feed_or_fixture"),
            r.get("review_status", "verified"),
        )
        if not row["url"] or row["url"] in seen_urls or row["near_dup_key"] in seen_near_dups:
            continue
        seen_urls.add(row["url"])
        seen_near_dups.add(row["near_dup_key"])
        clean_pool.append(row)

    shared_path = os.path.join(INTEL_DIR, "shared_hosting", "shared_hosting_dataset.csv")
    for r in csv.DictReader(open(shared_path, encoding="utf-8")):
        if r["label"] != "CONFIRMED_LEGITIMATE":
            continue
        row = enrich_row(
            r["url"],
            r["label"],
            r["evidence_source"],
            r.get("collection_timestamp", NOW_ISO),
            r.get("domain_ownership_evidence", ""),
            "curated_paas_deployment",
            r.get("review_status", "verified_human_curated"),
        )
        if not row["url"] or row["url"] in seen_urls or row["near_dup_key"] in seen_near_dups:
            continue
        seen_urls.add(row["url"])
        seen_near_dups.add(row["near_dup_key"])
        clean_pool.append(row)

    # Separate provider-held-out evaluation set (netlify.app, web.app, firebaseapp.com)
    provider_heldout_rows = [r for r in clean_pool if r["hosting_provider"] in HELD_OUT_PROVIDERS]
    dev_pool = [r for r in clean_pool if r["hosting_provider"] not in HELD_OUT_PROVIDERS]

    # Split dev_pool strictly by evaluation_group_id into train (70%), calibration (15%), dev_val (15%)
    dev_urls = np.array([r["url"] for r in dev_pool])
    dev_y = np.array([1 if r["label"] == "CONFIRMED_MALICIOUS" else 0 for r in dev_pool])
    dev_groups = np.array([r["evaluation_group_id"] for r in dev_pool])

    g1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=96)
    tr_i, tmp_i = next(g1.split(dev_urls, dev_y, dev_groups))
    g2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=96)
    cal_r, val_r = next(g2.split(dev_urls[tmp_i], dev_y[tmp_i], dev_groups[tmp_i]))
    cal_i = tmp_i[cal_r]
    val_i = tmp_i[val_r]

    train_rows = [dev_pool[i] for i in tr_i]
    cal_rows = [dev_pool[i] for i in cal_i]
    dev_val_rows = [dev_pool[i] for i in val_i]

    # 5. Locked Final Test Set: strictly uncontaminated, never-inspected records from local splits_v5_1 / splits_v2
    used_groups = {r["evaluation_group_id"] for r in clean_pool} | historical_test_groups
    used_reg_domains = {r["registrable_domain"] for r in clean_pool} | {hist_records[i]["registrable_domain"] for i in test_idx}

    locked_test_rows: List[Dict[str, Any]] = []
    for p, src_name in (
        (os.path.join(ML_ROOT, "datasets", "splits_v5_1", "website_test.json"), "splits_v5_1_website_test"),
        (os.path.join(ML_ROOT, "datasets", "splits_v2", "url_test.json"), "splits_v2_url_test"),
    ):
        if not os.path.exists(p):
            continue
        d = json.load(open(p, encoding="utf-8"))
        for s in d.get("samples", []):
            raw_u = s.get("url")
            if not raw_u:
                continue
            lbl_raw = str(s.get("label", "")).lower()
            lbl = "CONFIRMED_MALICIOUS" if lbl_raw in ("phishing", "malicious") else "LIKELY_LEGITIMATE"
            row = enrich_row(
                raw_u,
                lbl,
                s.get("source", src_name),
                "2026-10-31T00:00:00Z",
                f"Held-out record from {src_name}",
                "tranco_ranking" if lbl == "LIKELY_LEGITIMATE" else "threat_feed_url",
                "locked_uninspected_candidate",
            )
            if not row["url"] or row["url"] in seen_urls or row["near_dup_key"] in seen_near_dups:
                continue
            if row["evaluation_group_id"] in used_groups or row["registrable_domain"] in used_reg_domains:
                continue
            if row["hosting_provider"] in HELD_OUT_PROVIDERS:
                continue
            seen_urls.add(row["url"])
            seen_near_dups.add(row["near_dup_key"])
            used_groups.add(row["evaluation_group_id"])
            locked_test_rows.append(row)

    # Write all split CSVs
    split_files = {
        "train": (os.path.join(OUT_DIR, "train.csv"), train_rows),
        "calibration": (os.path.join(OUT_DIR, "calibration.csv"), cal_rows),
        "dev_val": (os.path.join(OUT_DIR, "dev_val.csv"), dev_val_rows),
        "locked_final_test": (os.path.join(OUT_DIR, "locked_final_test.csv"), locked_test_rows),
        "provider_heldout_eval": (os.path.join(OUT_DIR, "provider_heldout_eval.csv"), provider_heldout_rows),
    }
    manifest_splits = {}
    for name, (fpath, rlist) in split_files.items():
        write_csv(fpath, SPLIT_COLUMNS, rlist)
        manifest_splits[name] = {
            "path": os.path.relpath(fpath, REPO_ROOT).replace("\\", "/"),
            "sha256": sha256_file(fpath),
            "count": len(rlist),
            "unique_evaluation_groups": len({r["evaluation_group_id"] for r in rlist}),
            "label_counts": dict(Counter(r["label"] for r in rlist)),
        }

    manifest = {
        "protocol_version": "9.6.0",
        "generated_at": NOW_ISO,
        "held_out_providers": sorted(HELD_OUT_PROVIDERS),
        "inventory_file": "scamshield-intelligence/phase9_6/inventory_sha256.json",
        "inventory_file_count": inv["file_count"],
        "contamination_register_count": len(contamination_rows),
        "historical_fn_regression_count": len(fn_regression_rows),
        "splits": manifest_splits,
    }
    with open(os.path.join(OUT_DIR, "phase9_6_split_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(json.dumps(manifest["splits"], indent=2))


if __name__ == "__main__":
    main()
