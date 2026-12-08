"""
Unified Website Evidence Engine (Phases 10 & 11).
Integrates static fetch completeness, form extraction, sensitive field classification,
destination analysis, page context, brand impersonation, and optional shadow ML
into a single explainable, schema-validated WebsiteIntelligenceReport.
"""

from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from .brand_analyzer import analyze_brand_impersonation
from .context_analyzer import analyze_page_context, extract_visible_text_and_title
from .destination_analyzer import analyze_all_form_destinations, get_registrable_domain
from .dynamic_inspector import DynamicInspectionResult, inspect_dynamic_page
from .fetcher import SafeWebsiteFetcher
from .field_classifier import classify_form_fields
from .form_extractor import extract_forms_from_html
from .iframe_analyzer import IframeMetadata, analyze_iframes
from .js_analyzer import JavaScriptAnalysisSummary, analyze_static_javascript
from .models import (
    BrandImpersonationAnalysis,
    ClassifiedField,
    CompletenessInfo,
    DestinationAnalysis,
    DestinationClassification,
    EvidenceFinding,
    ExtractedForm,
    FetchResult,
    InspectionCompletenessStatus,
    PageContextAnalysis,
    PlainLanguageSummary,
    RiskAssessment,
    SensitiveFieldCategory,
    WebsiteIntelligenceReport,
    WebsiteSummary,
)

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 90,
    "high": 70,
    "medium": 30,
    "low": 10,
    "info": 0,
}

INCOMPLETE_STATUSES = {
    InspectionCompletenessStatus.PARTIAL,
    InspectionCompletenessStatus.TRUNCATED,
    InspectionCompletenessStatus.AUTHENTICATION_REQUIRED,
    InspectionCompletenessStatus.CAPTCHA_PROTECTED,
    InspectionCompletenessStatus.UNSUPPORTED_CONTENT,
}

FAILED_STATUSES = {
    InspectionCompletenessStatus.BLOCKED,
    InspectionCompletenessStatus.UNREACHABLE,
    InspectionCompletenessStatus.FAILED,
}


def calculate_deterministic_score(findings: List[EvidenceFinding]) -> int:
    """Mirror ScamShield detectionEngine.ts scoring: deduplicated by indicator_type with severity floor."""
    if not findings:
        return 0
    deduped: Dict[str, EvidenceFinding] = {}
    for f in findings:
        existing = deduped.get(f.indicator_type)
        if existing is None or SEVERITY_WEIGHTS[f.severity] > SEVERITY_WEIGHTS[existing.severity]:
            deduped[f.indicator_type] = f

    total_score = 0
    max_weight = 0
    for f in deduped.values():
        w = SEVERITY_WEIGHTS.get(f.severity, 0)
        total_score += w
        max_weight = max(max_weight, w)

    if max_weight == 0:
        return 0
    return min(100, max(max_weight, round(total_score * 0.75)))


def map_score_to_verdict(score: int) -> str:
    if score >= 85:
        return "CRITICAL RISK"
    if score >= 65:
        return "HIGH RISK"
    if score >= 40:
        return "SUSPICIOUS"
    if score >= 20:
        return "LOW RISK"
    return "SAFE SIGNALS DETECTED"


def _build_findings(
    *,
    completeness: CompletenessInfo,
    forms: List[ExtractedForm],
    fields: List[ClassifiedField],
    destinations: List[DestinationAnalysis],
    context: PageContextAnalysis,
    brand: BrandImpersonationAnalysis,
    timestamp: str,
) -> List[EvidenceFinding]:
    findings: List[EvidenceFinding] = []
    idx = 0

    def _add(
        indicator_type: str,
        severity: str,
        confidence: Optional[float],
        source: str,
        observed: str,
        explanation: str,
        form_id: Optional[str] = None,
        dest_host: Optional[str] = None,
    ) -> None:
        nonlocal idx
        idx += 1
        findings.append(
            EvidenceFinding(
                finding_id=f"find_{idx:03d}",
                indicator_type=indicator_type,
                severity=severity,  # type: ignore[arg-type]
                confidence=confidence,
                evidence_source=source,
                observed_element=observed,
                explanation=explanation,
                related_form_id=form_id,
                destination_hostname=dest_host,
                inspection_completeness=completeness.inspection_completeness,
                timestamp=timestamp,
            )
        )

    dest_by_form = {d.form_identifier: d for d in destinations}
    fields_by_form: Dict[str, List[ClassifiedField]] = {}
    for f in fields:
        fields_by_form.setdefault(f.form_identifier, []).append(f)

    # 1. Observed sensitive field collection findings (contextual severity)
    cat_to_indicator = {
        SensitiveFieldCategory.EMAIL: "EMAIL_COLLECTION_FORM",
        SensitiveFieldCategory.PASSWORD: "PASSWORD_COLLECTION_FORM",
        SensitiveFieldCategory.OTP: "OTP_COLLECTION_FORM",
        SensitiveFieldCategory.PAYMENT_CARD: "PAYMENT_CARD_COLLECTION_FORM",
        SensitiveFieldCategory.BANKING: "BANKING_INFORMATION_COLLECTION",
        SensitiveFieldCategory.UPI: "UPI_INFORMATION_COLLECTION",
        SensitiveFieldCategory.GOVERNMENT_ID: "GOVERNMENT_ID_COLLECTION",
    }

    for form_id, f_list in fields_by_form.items():
        dest = dest_by_form.get(form_id)
        dest_host = dest.destination_hostname if dest else None
        is_susp_dest = dest is not None and dest.classification in (
            DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION,
            DestinationClassification.CROSS_ORIGIN_UNKNOWN,
            DestinationClassification.INVALID_DESTINATION,
        )
        is_third_party_form = dest is not None and dest.classification == DestinationClassification.VERIFIED_THIRD_PARTY_PROVIDER

        seen_cats = set()
        for fld in f_list:
            ind_type = cat_to_indicator.get(fld.category)
            if not ind_type or fld.category in seen_cats:
                continue
            seen_cats.add(fld.category)

            # Password/OTP on a 3rd-party survey provider (e.g. Google Forms) is high risk
            if is_third_party_form and fld.category in (
                SensitiveFieldCategory.PASSWORD,
                SensitiveFieldCategory.OTP,
                SensitiveFieldCategory.PAYMENT_CARD,
                SensitiveFieldCategory.BANKING,
            ):
                _add(
                    ind_type,
                    "high",
                    fld.confidence,
                    "field_classifier+destination_analyzer",
                    f"form={form_id}, field={fld.field_name or fld.input_type}, provider={dest.third_party_provider}",
                    f"Third-party form provider ({dest.third_party_provider}) is being used to collect {fld.category.value} data.",
                    form_id=form_id,
                    dest_host=dest_host,
                )
            else:
                _add(
                    ind_type,
                    "info",
                    fld.confidence,
                    "field_classifier",
                    f"form={form_id}, field={fld.field_name or fld.input_type}",
                    f"Observed {fld.category.value} input field ({fld.label_or_description or fld.input_type}).",
                    form_id=form_id,
                    dest_host=dest_host,
                )

        # Combination: sensitive fields + suspicious/cross-origin destination
        high_sens = [
            fld for fld in f_list
            if fld.category in (
                SensitiveFieldCategory.PASSWORD,
                SensitiveFieldCategory.OTP,
                SensitiveFieldCategory.PAYMENT_CARD,
                SensitiveFieldCategory.BANKING,
                SensitiveFieldCategory.UPI,
            )
        ]
        if high_sens and is_susp_dest and dest is not None:
            cats_str = ", ".join(sorted({f.category.value for f in high_sens}))
            sev = "critical" if (
                dest.classification == DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION
                or SensitiveFieldCategory.PASSWORD in {f.category for f in high_sens}
                or SensitiveFieldCategory.OTP in {f.category for f in high_sens}
            ) else "high"
            _add(
                "CROSS_ORIGIN_CREDENTIAL_SUBMISSION",
                sev,
                0.93,
                "destination_analyzer",
                f"form={form_id} -> {dest_host or dest.raw_action} ({cats_str})",
                f"Sensitive fields ({cats_str}) submit to external/unverified destination '{dest_host or dest.raw_action}'.",
                form_id=form_id,
                dest_host=dest_host,
            )
            if dest.classification == DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION:
                _add(
                    "SUSPICIOUS_EXTERNAL_FORM_ACTION",
                    "critical",
                    0.95,
                    "destination_analyzer",
                    f"form={form_id} -> {dest_host}",
                    dest.explanation,
                    form_id=form_id,
                    dest_host=dest_host,
                )

    # 2. Brand impersonation findings
    if brand.domain_impersonation_suspected:
        sev = "critical" if brand.credential_submission_destination_suspicious or any(
            f.category in (SensitiveFieldCategory.PASSWORD, SensitiveFieldCategory.OTP) for f in fields
        ) else "high"
        _add(
            "BRAND_IMPERSONATION_SUSPECTED",
            sev,
            0.90,
            "brand_analyzer",
            f"imitated={brand.brand_visually_imitated}",
            brand.explanation,
        )

    # 3. Social engineering findings (never critical from a single weak signal)
    for se in context.social_engineering_findings:
        _add(
            "SOCIAL_ENGINEERING_URGENCY" if se.pattern_type == "URGENCY_COERCION" else se.pattern_type,
            se.severity,
            se.confidence,
            "context_analyzer",
            se.matched_phrase,
            se.explanation,
        )

    return findings


def _build_plain_language_summary(
    *,
    completeness: CompletenessInfo,
    fields: List[ClassifiedField],
    destinations: List[DestinationAnalysis],
    findings: List[EvidenceFinding],
    verdict: str,
    limitations: List[str],
) -> PlainLanguageSummary:
    if completeness.inspection_completeness in FAILED_STATUSES:
        return PlainLanguageSummary(
            what_website_asks="Could not be determined because the website could not be safely fetched.",
            where_info_sent="Could not be determined.",
            why_suspicious_or_not=completeness.completeness_reason or "Inspection was blocked or unreachable.",
            what_could_not_be_verified="Page HTML, forms, submission destinations, and dynamic scripts could not be inspected.",
        )

    requested_cats = sorted({
        f.category.value.replace("_", " ").title()
        for f in fields
        if f.category != SensitiveFieldCategory.UNKNOWN
    })
    if requested_cats:
        asks = f"This website requests: {', '.join(requested_cats)}."
    elif completeness.dynamic_content_inspected:
        asks = "No sensitive personal, credential, or payment fields were observed in the inspected DOM."
    else:
        asks = "No sensitive fields were observed in the inspected static HTML; JavaScript-rendered fields and forms may not have been observed."

    if destinations:
        dest_strs = [
            f"{d.form_identifier} → {d.destination_hostname or 'current page'} ({d.classification.value})"
            for d in destinations[:5]
        ]
        where_sent = "Observed form submission destinations: " + "; ".join(dest_strs) + "."
    elif completeness.dynamic_content_inspected:
        where_sent = "No HTML <form> submission destinations were observed in the inspected DOM."
    else:
        where_sent = "No HTML <form> submission destinations were observed in the inspected static HTML; JavaScript-rendered forms were not inspected."

    high_findings = [f for f in findings if f.severity in ("high", "critical")]
    if high_findings:
        why = f"Verdict is {verdict} due to: " + " ".join(f.explanation for f in high_findings[:3])
    elif verdict == "UNVERIFIED_INCOMPLETE":
        why = "No high-risk signals were found in the partial slice, but inspection was incomplete so safety cannot be confirmed."
    elif completeness.overall_inspection_status != "COMPLETE":
        why = (
            "0/100 means no risk indicators were scored within the inspected scope. "
            "It does not certify the website as legitimate or harmless, because overall inspection coverage is partial."
        )
    else:
        why = (
            "0/100 means no risk indicators were scored within the inspected scope. "
            "It does not certify the website as legitimate or harmless."
        )

    if limitations:
        cleaned_limits = [l.strip().rstrip(";.") + "." for l in limitations if l and l.strip()]
        unverified = " ".join(cleaned_limits)
    else:
        unverified = "None — all applicable inspection dimensions completed."
    return PlainLanguageSummary(
        what_website_asks=asks,
        where_info_sent=where_sent,
        why_suspicious_or_not=why,
        what_could_not_be_verified=unverified,
    )


def inspect_html_snapshot(
    *,
    submitted_url: str,
    final_url: str,
    html: str,
    http_status: int = 200,
    completeness: Optional[CompletenessInfo] = None,
    redirects: Optional[List[Any]] = None,
    dynamic_dimension_status: Optional[str] = None,
    threat_intel_lookup: Optional[Callable[[str], Optional[str]]] = None,
    shadow_ml_runner: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> WebsiteIntelligenceReport:
    """Run the full static Website Intelligence analysis pipeline on an HTML snapshot."""
    now_iso = datetime.now(timezone.utc).isoformat()
    parsed = urlparse(final_url or submitted_url)
    host = (parsed.hostname or "").lower()
    reg_domain = get_registrable_domain(host)

    comp = completeness or CompletenessInfo(
        response_fetch_complete=True,
        response_truncated=False,
        static_html_analysis_complete=True,
        dynamic_content_inspected=False,
        forms_analysis_complete=True,
        iframe_analysis_complete=False,
        javascript_analysis_complete=False,
        external_destination_analysis_complete=True,
        inspection_completeness=InspectionCompletenessStatus.COMPLETE_STATIC,
        static_html_status="COMPLETE",
        overall_inspection_status="PARTIAL",
        completeness_reason="Static HTML analyzed; dynamic JavaScript content was not inspected.",
    )

    extraction = extract_forms_from_html(html, final_url or submitted_url)
    title, visible_text = extract_visible_text_and_title(html)
    classified_fields = classify_form_fields(
        extraction.forms,
        orphan_inputs=extraction.orphan_inputs,
        page_context_text=f"{title} {visible_text[:800]}",
    )
    destinations = analyze_all_form_destinations(
        extraction.forms,
        final_url or submitted_url,
        threat_intel_lookup=threat_intel_lookup,
    )
    context = analyze_page_context(html, classified_fields, destinations)
    brand = analyze_brand_impersonation(
        html=html,
        page_url=final_url or submitted_url,
        title=title,
        visible_text=visible_text,
        classified_fields=classified_fields,
        destinations=destinations,
    )
    iframes: List[IframeMetadata] = analyze_iframes(html, final_url or submitted_url)
    js_summary: JavaScriptAnalysisSummary = analyze_static_javascript(html, final_url or submitted_url)

    comp.forms_analysis_complete = True
    comp.external_destination_analysis_complete = True
    comp.iframe_analysis_complete = True
    comp.javascript_analysis_complete = True

    findings = _build_findings(
        completeness=comp,
        forms=extraction.forms,
        fields=classified_fields,
        destinations=destinations,
        context=context,
        brand=brand,
        timestamp=now_iso,
    )
    for idx_f, iframe in enumerate(iframes):
        if not iframe.is_same_origin and iframe.provider:
            findings.append(
                EvidenceFinding(
                    finding_id=f"find_iframe_{idx_f:02d}",
                    indicator_type="UNVERIFIED_EXTERNAL_FORM_PROVIDER",
                    severity="info",
                    confidence=0.85,
                    evidence_source="iframe_analyzer",
                    observed_element=f"iframe[{iframe.iframe_index}] -> {iframe.hostname} ({iframe.provider})",
                    explanation=iframe.notes,
                    destination_hostname=iframe.hostname,
                    inspection_completeness=comp.inspection_completeness,
                    timestamp=now_iso,
                )
            )
    for idx_j, jf in enumerate(js_summary.findings):
        findings.append(
            EvidenceFinding(
                finding_id=f"find_js_{idx_j:02d}",
                indicator_type=jf["type"],
                severity=jf["severity"],  # type: ignore[arg-type]
                confidence=0.75,
                evidence_source="js_analyzer",
                observed_element=jf["detail"][:160],
                explanation=jf["detail"],
                inspection_completeness=comp.inspection_completeness,
                timestamp=now_iso,
            )
        )

    score = calculate_deterministic_score(findings)
    verdict = map_score_to_verdict(score)
    if comp.inspection_completeness in INCOMPLETE_STATUSES and score <= 20:
        verdict = "UNVERIFIED_INCOMPLETE"

    limitations: List[str] = []
    if not comp.dynamic_content_inspected:
        limitations.append("Dynamic JavaScript-rendered content was not inspected.")
    if any(not i.is_same_origin for i in iframes):
        limitations.append("Cross-origin iframe contents were not inspected (CROSS_ORIGIN_CONTENT_NOT_INSPECTED).")
    if comp.response_truncated:
        limitations.append("Response exceeded size cap and was truncated.")

    ti_status = "not_checked"
    ti_matches: List[str] = []
    if threat_intel_lookup is not None and reg_domain:
        try:
            ti_hit = threat_intel_lookup(reg_domain)
            if ti_hit:
                ti_status = "matched_threat"
                ti_matches.append(ti_hit)
            else:
                ti_status = "checked_no_match"
        except Exception:
            ti_status = "unavailable"

    # Compute independent static_html_status, dimension_statuses, and overall_inspection_status
    comp.static_html_status = (
        "FAILED"
        if comp.inspection_completeness in FAILED_STATUSES
        else "COMPLETE"
        if comp.static_html_analysis_complete
        else "PARTIAL"
    )

    reach_dim = "FAILED" if comp.inspection_completeness in FAILED_STATUSES else ("PARTIAL" if http_status >= 400 else "COMPLETED")
    redir_dim = "NOT_INSPECTED" if redirects is None else "COMPLETED"
    static_dim = "COMPLETED" if comp.static_html_status == "COMPLETE" else ("FAILED" if comp.static_html_status == "FAILED" else "PARTIAL")
    forms_dim = "COMPLETED" if (comp.forms_analysis_complete and comp.external_destination_analysis_complete) else "PARTIAL"
    ti_dim = (
        "COMPLETED"
        if ti_status in ("checked_no_match", "matched_threat")
        else ("UNAVAILABLE" if ti_status == "unavailable" else "NOT_INSPECTED")
    )
    if comp.dynamic_content_inspected:
        dyn_dim = "COMPLETED"
    elif dynamic_dimension_status in ("UNAVAILABLE", "NOT_ENABLED", "NOT_SUPPORTED", "NOT_INSPECTED", "FAILED"):
        dyn_dim = dynamic_dimension_status
    else:
        dyn_dim = "NOT_ENABLED"

    comp.dimension_statuses = {
        "website_reachability": reach_dim,  # type: ignore[dict-item]
        "redirect_handling": redir_dim,  # type: ignore[dict-item]
        "static_html_analysis": static_dim,  # type: ignore[dict-item]
        "forms_and_destinations": forms_dim,  # type: ignore[dict-item]
        "threat_intelligence": ti_dim,  # type: ignore[dict-item]
        "dynamic_javascript": dyn_dim,  # type: ignore[dict-item]
    }

    required_ok = (
        reach_dim == "COMPLETED"
        and redir_dim == "COMPLETED"
        and static_dim == "COMPLETED"
        and forms_dim == "COMPLETED"
        and ti_dim == "COMPLETED"
        and dyn_dim not in ("UNAVAILABLE", "FAILED")
    )
    comp.overall_inspection_status = (
        "FAILED"
        if comp.static_html_status == "FAILED"
        else ("COMPLETE" if required_ok else "PARTIAL")
    )

    if ti_status == "not_checked":
        limitations.append("Threat-intelligence database lookup was not performed.")
    elif ti_status == "unavailable":
        limitations.append("Threat-intelligence service was unavailable during inspection.")
    if redir_dim == "NOT_INSPECTED":
        limitations.append("Redirect handling was not inspected.")

    ml_out: Dict[str, Any] = {"production_active": False, "status": "not_run"}
    if shadow_ml_runner is not None:
        ml_out = shadow_ml_runner(
            {
                "url": final_url or submitted_url,
                "title": title,
                "body_text": visible_text[:3500],
                "has_password_input": any(f.category == SensitiveFieldCategory.PASSWORD for f in classified_fields),
                "has_otp_input": any(f.category == SensitiveFieldCategory.OTP for f in classified_fields),
                "has_card_input": any(f.category == SensitiveFieldCategory.PAYMENT_CARD for f in classified_fields),
                "external_form_action": any(
                    d.classification in (
                        DestinationClassification.CROSS_ORIGIN_UNKNOWN,
                        DestinationClassification.SUSPICIOUS_EXTERNAL_DESTINATION,
                    )
                    for d in destinations
                ),
                "is_https": parsed.scheme.lower() == "https",
            }
        )

    summary = _build_plain_language_summary(
        completeness=comp,
        fields=classified_fields,
        destinations=destinations,
        findings=findings,
        verdict=verdict,
        limitations=limitations,
    )

    return WebsiteIntelligenceReport(
        schema_version="1.0",
        inspected_at=now_iso,
        website=WebsiteSummary(
            submitted_url=submitted_url,
            final_url=final_url,
            hostname=host,
            registrable_domain=reg_domain,
            title=title,
            http_status=http_status,
            is_https=parsed.scheme.lower() == "https",
            redirects=redirects or [],
        ),
        inspection=comp,
        forms=extraction.forms,
        sensitive_fields=classified_fields,
        submission_destinations=destinations,
        iframes=[i.model_dump() for i in iframes],
        javascript_findings=js_summary.findings + [
            {
                "type": "JS_SUMMARY",
                "severity": "info",
                "external_script_count": js_summary.external_script_count,
                "inline_script_count": js_summary.inline_script_count,
                "external_script_hosts": js_summary.external_script_hosts,
                "third_party_script_hosts": js_summary.third_party_script_hosts,
                "observable_fetch_destinations": js_summary.observable_fetch_destinations,
                "observable_redirect_targets": js_summary.observable_redirect_targets,
                "dynamic_form_creation_detected": js_summary.dynamic_form_creation_detected,
                "obfuscation_indicators_detected": js_summary.obfuscation_indicators_detected,
            }
        ],
        social_engineering_findings=context.social_engineering_findings,
        page_context=context,
        brand_analysis=brand,
        threat_intelligence={"status": ti_status, "matches": ti_matches},
        ml_analysis=ml_out,
        findings=findings,
        risk=RiskAssessment(
            score=score,
            verdict=verdict,  # type: ignore[arg-type]
            explanation=summary.why_suspicious_or_not,
            deterministic_rule_ids=sorted({f.indicator_type for f in findings}),
            detection_method="rules",
        ),
        plain_language_summary=summary,
        limitations=limitations,
    )


def inspect_website_static(
    raw_url: str,
    *,
    fetcher: Optional[SafeWebsiteFetcher] = None,
    include_dynamic: bool = False,
    dynamic_runner: Optional[Callable[[str], DynamicInspectionResult]] = None,
    threat_intel_lookup: Optional[Callable[[str], Optional[str]]] = None,
    shadow_ml_runner: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> WebsiteIntelligenceReport:
    """Fetch a URL safely and run the complete Website Intelligence pipeline (with optional dynamic rendering)."""
    active_fetcher = fetcher or SafeWebsiteFetcher()
    fetch_res: FetchResult = active_fetcher.fetch(raw_url)
    now_iso = datetime.now(timezone.utc).isoformat()

    if fetch_res.completeness.inspection_completeness in FAILED_STATUSES or not fetch_res.final_url:
        fetch_res.completeness.static_html_status = "FAILED"
        fetch_res.completeness.overall_inspection_status = "FAILED"
        fetch_res.completeness.dimension_statuses = {
            "website_reachability": "FAILED",
            "redirect_handling": "FAILED",
            "static_html_analysis": "FAILED",
            "forms_and_destinations": "NOT_INSPECTED",
            "threat_intelligence": "NOT_INSPECTED",
            "dynamic_javascript": "NOT_INSPECTED",
        }
        limitations = [fetch_res.error or fetch_res.completeness.completeness_reason or "Website fetch failed."]
        summary = _build_plain_language_summary(
            completeness=fetch_res.completeness,
            fields=[],
            destinations=[],
            findings=[],
            verdict="UNABLE TO INSPECT",
            limitations=limitations,
        )
        parsed = urlparse(raw_url or "")
        return WebsiteIntelligenceReport(
            schema_version="1.0",
            inspected_at=now_iso,
            website=WebsiteSummary(
                submitted_url=raw_url,
                final_url=fetch_res.final_url,
                hostname=fetch_res.hostname or (parsed.hostname or None),
                registrable_domain=get_registrable_domain(fetch_res.hostname or (parsed.hostname or "")),
                http_status=fetch_res.http_status,
                redirects=fetch_res.redirects,
            ),
            inspection=fetch_res.completeness,
            risk=RiskAssessment(
                score=None,
                verdict="UNABLE TO INSPECT",
                explanation=fetch_res.error or fetch_res.completeness.completeness_reason,
                detection_method="unavailable",
            ),
            plain_language_summary=summary,
            limitations=limitations,
        )

    html_to_analyze = fetch_res.html
    comp = fetch_res.completeness
    extra_limitation: Optional[str] = None
    dyn_dim_status = "NOT_ENABLED"

    if comp.inspection_completeness in (
        InspectionCompletenessStatus.AUTHENTICATION_REQUIRED,
        InspectionCompletenessStatus.CAPTCHA_PROTECTED,
        InspectionCompletenessStatus.UNSUPPORTED_CONTENT,
    ):
        dyn_dim_status = "NOT_SUPPORTED"
    elif include_dynamic:
        dyn = dynamic_runner(fetch_res.final_url) if dynamic_runner else inspect_dynamic_page(fetch_res.final_url)
        if dyn.dynamic_content_inspected and dyn.rendered_html:
            html_to_analyze = dyn.rendered_html
            dyn_dim_status = "COMPLETED"
            comp = CompletenessInfo(
                response_fetch_complete=True,
                response_truncated=fetch_res.truncated,
                static_html_analysis_complete=True,
                dynamic_content_inspected=True,
                forms_analysis_complete=True,
                iframe_analysis_complete=True,
                javascript_analysis_complete=True,
                external_destination_analysis_complete=True,
                inspection_completeness=InspectionCompletenessStatus.COMPLETE_WITH_DYNAMIC_CONTENT,
                static_html_status="COMPLETE",
                overall_inspection_status="PARTIAL",
                completeness_reason=dyn.status_reason,
                challenge_detected=comp.challenge_detected,
                challenge_type=comp.challenge_type,
            )
        else:
            dyn_dim_status = "UNAVAILABLE"
            extra_limitation = dyn.status_reason

    report = inspect_html_snapshot(
        submitted_url=raw_url,
        final_url=fetch_res.final_url,
        html=html_to_analyze,
        http_status=fetch_res.http_status or 200,
        completeness=comp,
        redirects=fetch_res.redirects,
        dynamic_dimension_status=dyn_dim_status,
        threat_intel_lookup=threat_intel_lookup,
        shadow_ml_runner=shadow_ml_runner,
    )
    if extra_limitation:
        report.limitations.append(extra_limitation)
    return report
