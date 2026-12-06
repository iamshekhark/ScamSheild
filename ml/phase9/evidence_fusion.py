"""
ScamShield Phase 9.2 / 9.3 — Multi-Signal Evidence Fusion & Incomplete-Inspection Guard.
Maintains strict separation between:
1. url_model_prediction
2. website_model_prediction
3. rule_evidence
4. threat_intel_evidence
5. inspection_completeness
6. final_risk_score

Never flags a site solely because it uses Vercel, Framer, GitHub Pages, or shared hosting.
Never automatically classifies every external credential form as phishing without context.
Never labels an uncertain / uninspected page SAFE.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from phase9.features_v3_1 import PAAS_SUFFIXES


def evaluate_evidence_fusion(
    url: str,
    model_prob: Optional[float],
    model_version: str,
    rule_evidence: List[Dict[str, Any]],
    threat_intel_hit: bool = False,
    dom_inspected: bool = False,
    dom_signals: Optional[Dict[str, Any]] = None,
    website_model_prob: Optional[float] = None,
    website_model_version: Optional[str] = None,
) -> Dict[str, Any]:
    dom_signals = dom_signals or {}
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = (parsed.hostname or "").lower()
    is_paas = any(host == p or host.endswith("." + p) for p in PAAS_SUFFIXES)

    fusion_notes: List[str] = []
    score = 0
    for r in rule_evidence:
        sev = str(r.get("severity", "LOW")).upper()
        score += 85 if sev == "CRITICAL" else 42 if sev == "HIGH" else 20 if sev == "MEDIUM" else 8

    # Context-aware DOM credential-harvesting check:
    # Do not blindly flag every external form action (e.g. verified OAuth/SSO);
    # require supporting context (brand/title mismatch, urgency/coercion, or suspicious URL/model signal).
    has_login = bool(dom_signals.get("has_dom_login_form"))
    ext_form = bool(dom_signals.get("external_form_action"))
    has_brand_or_title_mismatch = bool(dom_signals.get("brand_title_mismatch"))
    has_coercion = bool(dom_signals.get("urgency_coercion"))
    url_suspicious = (model_prob is not None and model_prob >= 0.30) or len(rule_evidence) > 0

    if has_login and ext_form:
        if has_brand_or_title_mismatch or has_coercion or url_suspicious or dom_signals.get("unverified_external_destination", True):
            score = max(score, 75)
            fusion_notes.append("External credential form destination corroborated by phishing context")
        else:
            fusion_notes.append("External login form destination noted (verified/benign context)")

    if dom_signals.get("suspicious_redirect"):
        score = max(score, 55)
        fusion_notes.append("Suspicious external redirect detected")

    if threat_intel_hit:
        score = max(score, 90)
        fusion_notes.append("Corroborated by threat intelligence feed")

    model_uncertain = model_prob is not None and 0.15 <= model_prob < 0.50
    if not dom_inspected:
        completeness = "incomplete"
        fusion_notes.append("URL-only inspection cannot verify page content; DOM/threat-intel inspection required")
    elif model_prob is None:
        completeness = "partial"
    else:
        completeness = "complete"

    model_pred = (
        "unavailable" if model_prob is None
        else "malicious" if model_prob >= 0.50
        else "uncertain" if model_uncertain
        else "legitimate"
    )
    web_pred = (
        "unavailable" if website_model_prob is None
        else "malicious" if website_model_prob >= 0.50
        else "legitimate"
    )

    if model_prob is not None and model_prob >= 0.50:
        score = max(score, 55 if not rule_evidence and not threat_intel_hit else score)

    score = min(100, score)
    if completeness == "incomplete" and score < 20:
        verdict = "UNVERIFIED_INCOMPLETE"
    elif score >= 80:
        verdict = "CRITICAL"
    elif score >= 60:
        verdict = "HIGH"
    elif score >= 40:
        verdict = "MEDIUM"
    elif score >= 20:
        verdict = "LOW"
    else:
        verdict = "SAFE"

    return {
        "url": url,
        "hostname": host,
        "is_multi_tenant_paas": is_paas,
        "url_model_prediction": {
            "model_version": model_version,
            "calibrated_probability": round(model_prob, 6) if model_prob is not None else None,
            "label": model_pred,
        },
        "website_model_prediction": {
            "model_version": website_model_version,
            "calibrated_probability": round(website_model_prob, 6) if website_model_prob is not None else None,
            "label": web_pred,
        },
        "model_prediction": {
            "model_version": model_version,
            "calibrated_probability": round(model_prob, 6) if model_prob is not None else None,
            "label": model_pred,
        },
        "rule_evidence": rule_evidence,
        "threat_intel_evidence": {"matched": threat_intel_hit},
        "inspection_completeness": completeness,
        "trigger_additional_inspection": completeness == "incomplete",
        "final_risk_score": score,
        "final_verdict": verdict,
        "fusion_notes": fusion_notes,
    }
