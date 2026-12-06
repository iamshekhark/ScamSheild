"""
ScamShield Phase 5.4 — Controlled Shadow Observation, Disagreement Analysis,
Privacy Redaction, Human Review & Dataset Pipeline.
Strictly isolated from production verdicts and blocking decisions.
"""

import hashlib
import json
import os
import re
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import joblib
import numpy as np

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "datasets")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from calibration.calibrate import get_raw_scores_and_probs  # noqa: E402
from common import ARTIFACTS_DIR, MANIFESTS_DIR  # noqa: E402
from prepare_datasets import extract_registrable_domain, group_split, scrub_pii  # noqa: E402
from quality_analyzer import normalize_url  # noqa: E402

SCHEMA_VERSION = "shadow-obs-v1.0.0"

SENSITIVE_QUERY_KEYS = {
    "token", "access_token", "id_token", "refresh_token", "code", "state",
    "session", "sid", "auth", "password", "passwd", "pwd", "otp", "pin",
    "upi_pin", "cvv", "cvc", "key", "secret", "api_key", "email", "phone", "mobile",
}

SENSITIVE_TEXT_PATTERNS = [
    (re.compile(r"(?i)(authorization|cookie|set-cookie|x-api-key)\s*:\s*[^\r\n]+"), r"\1: [REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|otp|upi\s*pin|cvv|cvc|session_id|token)\s*[:=]\s*[^\s,;]+"), r"\1=[REDACTED]"),
    (re.compile(r"\b\d{12,19}\b"), "[REDACTED_CARD_OR_ACCOUNT]"),
]

VALID_REVIEW_STATUSES = {
    "confirmed_legitimate",
    "confirmed_malicious",
    "suspicious_unconfirmed",
    "inconclusive",
    "insufficient_evidence",
    "duplicate_case",
}

DISAGREEMENT_CATEGORIES = {
    "agreement",
    "potential_false_positive",
    "potential_false_negative",
    "model_uncertainty",
    "missing_evidence",
    "inspection_failure",
    "label_uncertainty",
    "requires_manual_review",
}


def redact_sensitive_text(text: str) -> str:
    if not text:
        return ""
    cleaned = scrub_pii(str(text))
    for pattern, repl in SENSITIVE_TEXT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned[:1000]


def privacy_safe_url(raw_url: str) -> str:
    try:
        u = urlparse(str(raw_url or "").strip())
        if u.scheme not in ("http", "https") or not u.hostname:
            return "[INVALID_URL]"
        safe_q = []
        for k, v in parse_qsl(u.query, keep_blank_values=True):
            if k.lower() in SENSITIVE_QUERY_KEYS:
                safe_q.append((k, "[REDACTED]"))
            else:
                safe_q.append((k, v[:64]))
        netloc = u.hostname.lower()
        if u.port:
            netloc = f"{netloc}:{u.port}"
        return urlunparse((u.scheme.lower(), netloc, u.path or "/", "", urlencode(safe_q), ""))
    except Exception:
        return "[INVALID_URL]"


def _run_candidate_website_model(version: str, sample: Dict[str, Any]) -> Dict[str, Any]:
    art_path = os.path.join(ARTIFACTS_DIR, f"website_model_{version}.joblib")
    if not os.path.exists(art_path):
        return {"model_version": version, "status": "unavailable", "error": "Artifact not found"}
    t0 = time.perf_counter()
    try:
        bundle = joblib.load(art_path)
        classes = bundle["classes"]
        X = bundle["featurizer"]([sample])
        logits, raw = get_raw_scores_and_probs(bundle["model"], X, classes)
        probs = bundle["calibrator"].transform_probs(logits, raw)
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        leg_idx = classes.index("legitimate")
        threat_prob = float(1.0 - probs[0, leg_idx])
        thr = float(bundle.get("tuned_threat_threshold", 0.5))
        if threat_prob < thr:
            pred_label = "legitimate"
        else:
            nl = [j for j, c in enumerate(classes) if c != "legitimate"]
            pred_label = classes[max(nl, key=lambda j: probs[0, j])]

        raw_threat_prob = float(1.0 - raw[0, leg_idx])
        cand_score = int(round(threat_prob * 100))
        cand_verdict = "CRITICAL RISK" if cand_score >= 85 else "HIGH RISK" if cand_score >= 65 else "SUSPICIOUS" if cand_score >= 40 else "LOW RISK" if cand_score >= 20 else "SAFE SIGNALS DETECTED"
        return {
            "model_version": version,
            "model_name": bundle.get("model_type", "unknown"),
            "status": "executed",
            "production_active": False,
            "predicted_label": pred_label,
            "raw_probability": round(raw_threat_prob, 4),
            "calibrated_probability": round(threat_prob, 4),
            "candidate_risk_score": cand_score,
            "candidate_verdict": cand_verdict,
            "latency_ms": lat_ms,
        }
    except Exception as exc:
        return {
            "model_version": version,
            "status": "unavailable",
            "error": redact_sensitive_text(str(exc)),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }


def _run_url_model(raw_url: str, target_version: str = "url-model-v1.0.0") -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        reg_path = os.path.join(ARTIFACTS_DIR, "registry.json")
        with open(reg_path, encoding="utf-8") as rf:
            reg = json.load(rf)
        url_versions = reg.get("tasks", {}).get("url", {}).get("versions", {})
        if target_version not in url_versions:
            return {"model_version": target_version, "status": "unavailable", "error": "URL model version not registered"}
        latest_v = target_version
        art_rel = url_versions[latest_v].get("artifact_path", "")
        art_path = os.path.join(ML_ROOT, art_rel)
        if not os.path.exists(art_path):
            return {"model_version": latest_v, "status": "unavailable", "error": "Artifact not found"}
        bundle = joblib.load(art_path)
        classes = bundle["classes"]
        X = bundle["featurizer"]([{"url": normalize_url(raw_url)}])
        logits, raw = get_raw_scores_and_probs(bundle["model"], X, classes)
        probs = bundle["calibrator"].transform_probs(logits, raw)
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        leg_idx = classes.index("legitimate")
        threat_prob = float(1.0 - probs[0, leg_idx])
        pred_label = classes[int(np.argmax(probs[0]))]
        return {
            "model_version": latest_v,
            "model_name": bundle.get("model_type", "unknown"),
            "status": "executed",
            "production_active": False,
            "predicted_label": str(pred_label),
            "raw_probability": round(float(1.0 - raw[0, leg_idx]), 4),
            "calibrated_probability": round(threat_prob, 4),
            "candidate_risk_score": int(round(threat_prob * 100)),
            "latency_ms": lat_ms,
        }
    except Exception as exc:
        return {"model_version": "url-model", "status": "unavailable", "error": redact_sensitive_text(str(exc))}


def classify_disagreement(
    prod_score: int,
    inspection_completeness: str,
    url_out: Dict[str, Any],
    v1_1_out: Dict[str, Any],
    v1_2_out: Dict[str, Any],
) -> str:
    if inspection_completeness == "failed":
        return "inspection_failure"
    if inspection_completeness == "partial":
        return "missing_evidence"

    prod_threat = prod_score >= 40
    cand_outputs = [o for o in (url_out, v1_1_out, v1_2_out) if o.get("status") == "executed"]
    if not cand_outputs:
        return "missing_evidence"

    cand_threats = [o.get("predicted_label") != "legitimate" for o in cand_outputs]
    probs = [float(o.get("calibrated_probability", 0.5)) for o in cand_outputs]
    if any(0.35 <= p <= 0.65 for p in probs) and len(set(cand_threats)) > 1:
        return "model_uncertainty"

    if not prod_threat and any(cand_threats):
        return "potential_false_positive" if len(set(cand_threats)) > 1 else "requires_manual_review"
    if prod_threat and not any(cand_threats):
        return "potential_false_negative"
    if len(set(cand_threats)) > 1:
        return "label_uncertainty"
    return "agreement"


def run_shadow_observation(evidence: Dict[str, Any], user_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Executes shadow models on identical extracted inspection evidence.
    Never modifies or returns production verdicts/scores.
    """
    raw_url = str(evidence.get("url") or "")
    safe_url = privacy_safe_url(raw_url)
    domain = extract_registrable_domain(raw_url) or "unknown"
    completeness = str(evidence.get("inspection_completeness") or "complete")

    sample = {
        "url": safe_url if safe_url != "[INVALID_URL]" else raw_url,
        "title": redact_sensitive_text(str(evidence.get("title") or "")),
        "body_text": redact_sensitive_text(str(evidence.get("body_text") or "")),
        "has_password_input": bool(evidence.get("has_password_input", False)),
        "has_otp_input": bool(evidence.get("has_otp_input", False)),
        "has_card_input": bool(evidence.get("has_card_input", False)),
        "external_form_action": bool(evidence.get("external_form_action", False)),
        "external_link_ratio": float(evidence.get("external_link_ratio", 0.0)),
        "redirect_count": int(evidence.get("redirect_count", 0)),
        "has_suspicious_download": bool(evidence.get("has_suspicious_download", False)),
        "has_upi_id": bool(evidence.get("has_upi_id", False)),
        "has_phone_number": bool(evidence.get("has_phone_number", False)),
        "is_https": bool(evidence.get("is_https", raw_url.lower().startswith("https://"))),
    }

    url_out = _run_url_model(sample["url"])
    v1_1_out = _run_candidate_website_model("website-content-model-v1.1.0", sample)
    v1_2_out = _run_candidate_website_model("website-content-model-v1.2.0", sample)

    prod_score = int(evidence.get("production_score", 0))
    prod_verdict = str(evidence.get("production_verdict") or "SAFE SIGNALS DETECTED")
    disagreement = classify_disagreement(prod_score, completeness, url_out, v1_1_out, v1_2_out)

    total_model_lat = round(
        sum(float(o.get("latency_ms", 0.0)) for o in (url_out, v1_1_out, v1_2_out)), 3
    )

    return {
        "observation_id": f"obs_{uuid.uuid4().hex[:16]}",
        "inspection_id": str(evidence.get("inspection_id") or f"insp_{uuid.uuid4().hex[:12]}"),
        "user_id": user_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "schema_version": SCHEMA_VERSION,
        "privacy_safe_url": safe_url,
        "registrable_domain": domain,
        "production_verdict": prod_verdict,
        "production_score": prod_score,
        "deterministic_rule_ids": list(evidence.get("deterministic_rule_ids") or []),
        "reputation_output": evidence.get("reputation_output") or {"status": "unavailable"},
        "url_model_output": url_out,
        "website_v1_1_output": v1_1_out,
        "website_v1_2_output": v1_2_out,
        "disagreement_category": disagreement,
        "inspection_completeness": completeness,
        "page_extraction_status": str(evidence.get("page_extraction_status") or "ok"),
        "html_dom_extraction_status": str(evidence.get("html_dom_extraction_status") or "ok"),
        "redirect_count": int(evidence.get("redirect_count", 0)),
        "model_latency_ms": total_model_lat,
        "inspection_latency_ms": float(evidence.get("inspection_latency_ms", 0.0)),
        "evidence_provenance": {
            "source": str(evidence.get("source") or "inspect_website"),
            "raw_html_stored": False,
            "pii_redacted": True,
        },
        "error_info": redact_sensitive_text(str(evidence.get("error_info") or "")) or None,
    }


def submit_human_review(
    observation: Dict[str, Any],
    reviewer_id: str,
    review_status: str,
    evidence_notes: str,
    review_provenance: str = "analyst_manual_review",
) -> Dict[str, Any]:
    if review_status not in VALID_REVIEW_STATUSES:
        raise ValueError(f"Invalid review_status '{review_status}'.")
    if not reviewer_id or not str(reviewer_id).strip():
        raise ValueError("reviewer_id is required.")
    notes = redact_sensitive_text(evidence_notes)
    if review_status in ("confirmed_legitimate", "confirmed_malicious") and len(notes.strip()) < 10:
        raise ValueError("Confirmed labels require documented evidence_notes (>= 10 chars).")
    if observation.get("inspection_completeness") == "failed" and review_status in ("confirmed_legitimate", "confirmed_malicious"):
        raise ValueError("Cannot confirm ground-truth label from a failed inspection without independent evidence.")

    return {
        "observation_id": observation["observation_id"],
        "reviewer_id": str(reviewer_id).strip(),
        "review_status": review_status,
        "evidence_notes": notes,
        "review_provenance": review_provenance,
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
    }


def build_reviewed_dataset_v5_4(
    observations: List[Dict[str, Any]],
    reviews: List[Dict[str, Any]],
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Builds a domain-grouped, deduplicated dataset strictly from analyst-confirmed observations.
    Never converts unreviewed predictions or user reports into training labels.
    """
    review_by_obs = {r["observation_id"]: r for r in reviews}
    approved: List[Dict[str, Any]] = []
    seen_fp = set()
    skipped_unreviewed = 0
    skipped_duplicates = 0

    for obs in observations:
        rev = review_by_obs.get(obs["observation_id"])
        if not rev or rev["review_status"] not in ("confirmed_legitimate", "confirmed_malicious"):
            skipped_unreviewed += 1
            continue
        fp = hashlib.sha256(f"{obs['privacy_safe_url']}||{obs['registrable_domain']}".encode("utf-8")).hexdigest()
        if fp in seen_fp:
            skipped_duplicates += 1
            continue
        seen_fp.add(fp)
        approved.append({
            "id": obs["observation_id"],
            "url": obs["privacy_safe_url"],
            "group": obs["registrable_domain"],
            "label": "legitimate" if rev["review_status"] == "confirmed_legitimate" else "phishing",
            "source": obs.get("evidence_provenance", {}).get("source", "shadow_observation"),
            "reviewer_id": rev["reviewer_id"],
            "review_provenance": rev["review_provenance"],
            "reviewed_at": rev["reviewed_at"],
            "timestamp": obs["timestamp"],
        })

    if len(approved) >= 6:
        _, tr, va, te = group_split(approved, test_ratio=0.25, val_ratio=0.20, seed=42)
    else:
        tr, va, te = approved, [], []

    manifest = {
        "dataset_version": "5.4.0-shadow",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "approved_count": len(approved),
        "skipped_unreviewed_or_inconclusive": skipped_unreviewed,
        "skipped_duplicates": skipped_duplicates,
        "splits": {
            "train": len(tr),
            "validation": len(va),
            "test": len(te),
        },
        "zero_domain_leakage": len({x["group"] for x in tr} & {x["group"] for x in te}) == 0,
    }
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        for sp, arr in (("train", tr), ("validation", va), ("test", te)):
            with open(os.path.join(output_dir, f"shadow_{sp}.json"), "w", encoding="utf-8") as f:
                json.dump({"dataset_version": "5.4.0-shadow", "split": sp, "samples": arr}, f, indent=2)
        with open(os.path.join(output_dir, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
    return manifest


def _wilson_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    import math
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return (round(max(0.0, center - half), 6), round(min(1.0, center + half), 6))


def compute_statistical_evidence_summary(
    observations: List[Dict[str, Any]],
    reviews: List[Dict[str, Any]],
    model_key: str = "website_v1_2_output",
) -> Dict[str, Any]:
    """
    Computes domain-grouped statistical evidence strictly from analyst-confirmed reviews.
    Keeps synthetic_fixture, historical_dataset, controlled_staging, and authorized_real_world
    provenance counts separate and tracks the 3,000-domain FPR checkpoint.
    """
    review_by_obs = {r["observation_id"]: r for r in reviews}
    provenance_counts = Counter(
        obs.get("evidence_provenance", {}).get("campaign_source", obs.get("evidence_provenance", {}).get("source", "unknown"))
        for obs in observations
    )

    domain_records: Dict[str, Dict[str, Any]] = {}
    excluded_failed_or_unreviewed = 0
    html_dom_count = 0
    url_only_count = 0

    for obs in observations:
        if obs.get("html_dom_extraction_status") == "url_only":
            url_only_count += 1
        else:
            html_dom_count += 1

        if obs.get("inspection_completeness") == "failed":
            excluded_failed_or_unreviewed += 1
            continue
        rev = review_by_obs.get(obs["observation_id"])
        if not rev or rev.get("review_status") not in ("confirmed_legitimate", "confirmed_malicious"):
            excluded_failed_or_unreviewed += 1
            continue

        dom = obs.get("registrable_domain") or "unknown"
        if dom not in domain_records:
            m_out = obs.get(model_key) or {}
            pred_mal = m_out.get("status") == "executed" and m_out.get("predicted_label") != "legitimate"
            domain_records[dom] = {
                "true_label": rev["review_status"],
                "pred_malicious": pred_mal,
                "executed": m_out.get("status") == "executed",
            }

    legit_doms = [d for d in domain_records.values() if d["true_label"] == "confirmed_legitimate" and d["executed"]]
    mal_doms = [d for d in domain_records.values() if d["true_label"] == "confirmed_malicious" and d["executed"]]
    fp = sum(1 for d in legit_doms if d["pred_malicious"])
    fn = sum(1 for d in mal_doms if not d["pred_malicious"])

    return {
        "total_observations": len(observations),
        "unique_confirmed_domains": len(domain_records),
        "confirmed_legitimate_domains": len(legit_doms),
        "confirmed_malicious_domains": len(mal_doms),
        "excluded_failed_or_unreviewed": excluded_failed_or_unreviewed,
        "html_dom_count": html_dom_count,
        "url_only_count": url_only_count,
        "provenance_counts": dict(provenance_counts),
        "fp_numerator": fp,
        "fp_denominator": len(legit_doms),
        "fpr": round(fp / len(legit_doms), 6) if legit_doms else None,
        "fpr_wilson_95_ci": _wilson_ci(fp, len(legit_doms)) if legit_doms else None,
        "fn_numerator": fn,
        "fn_denominator": len(mal_doms),
        "fnr": round(fn / len(mal_doms), 6) if mal_doms else None,
        "fnr_wilson_95_ci": _wilson_ci(fn, len(mal_doms)) if mal_doms else None,
        "checkpoint_3000_met": len(legit_doms) >= 3000 and fp == 0 and html_dom_count >= 3000,
    }
