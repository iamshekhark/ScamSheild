import React, { useState } from "react";
import { invokeEdgeFunction } from "../lib/supabase";
import { AiInsightsPanel } from "./AiInsightsPanel";

export type InspectorVerdict =
  | "SAFE SIGNALS DETECTED"
  | "LOW RISK"
  | "SUSPICIOUS"
  | "HIGH RISK"
  | "CRITICAL RISK"
  | "UNVERIFIED_INCOMPLETE"
  | "UNABLE TO INSPECT";

export interface FindingDetail {
  what: string;
  why_it_matters: string;
  evidence: string;
  source: string;
  confidence: string;
  recommended_action: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
}

export interface WebsiteIntelligenceFormInput {
  field_index: number;
  tag_name: string;
  input_type: string;
  name?: string | null;
  input_id?: string | null;
  placeholder?: string | null;
  associated_label?: string | null;
  required?: boolean;
}

export interface WebsiteIntelligenceForm {
  form_identifier: string;
  form_index: number;
  form_name?: string | null;
  form_id?: string | null;
  action_url?: string | null;
  normalized_action_hostname?: string | null;
  http_method: string;
  origin_relationship: string;
  inputs: WebsiteIntelligenceFormInput[];
  hidden_field_count: number;
  visible_input_count: number;
}

export interface WebsiteIntelligenceSensitiveField {
  form_identifier: string;
  field_index: number;
  field_name?: string | null;
  input_type: string;
  label_or_description?: string | null;
  category: string;
  sensitivity_level: string;
  confidence: number;
  evidence: string[];
  explanation: string;
}

export interface WebsiteIntelligenceDestination {
  form_identifier: string;
  page_hostname: string;
  page_registrable_domain: string;
  destination_hostname?: string | null;
  destination_registrable_domain?: string | null;
  classification: string;
  third_party_provider?: string | null;
  suspicious_indicators: string[];
  explanation: string;
}

export interface WebsiteIntelligenceIframe {
  iframe_index: number;
  hostname?: string | null;
  provider?: string | null;
  title?: string | null;
  is_same_origin: boolean;
  inspection_status: string;
  notes: string;
}

export interface WebsiteIntelligencePlainSummary {
  what_website_asks: string;
  where_info_sent: string;
  why_suspicious_or_not: string;
  what_could_not_be_verified: string;
}

export interface WebsiteIntelligencePayload {
  schema_version: string;
  website: {
    submitted_url: string;
    final_url?: string | null;
    hostname?: string | null;
    registrable_domain?: string | null;
    title?: string;
    http_status?: number | null;
    is_https?: boolean | null;
    redirects?: Array<{
      from_url?: string;
      to_url?: string;
      status_code?: number;
      from?: string;
      to?: string;
      status?: number;
    }>;
  };
  inspection: {
    inspection_completeness: string;
    static_html_status?: "COMPLETE" | "PARTIAL" | "FAILED";
    overall_inspection_status?: "COMPLETE" | "PARTIAL" | "FAILED";
    dimension_statuses?: Record<string, string>;
    completeness_reason: string;
    response_fetch_complete: boolean;
    response_truncated: boolean;
    static_html_analysis_complete: boolean;
    dynamic_content_inspected: boolean;
    forms_analysis_complete: boolean;
    iframe_analysis_complete: boolean;
    javascript_analysis_complete: boolean;
  };
  forms: WebsiteIntelligenceForm[];
  sensitive_fields: WebsiteIntelligenceSensitiveField[];
  submission_destinations: WebsiteIntelligenceDestination[];
  iframes: WebsiteIntelligenceIframe[];
  javascript_findings: Array<Record<string, any>>;
  social_engineering_findings: Array<{
    pattern_type: string;
    severity: string;
    matched_phrase: string;
    explanation: string;
  }>;
  brand_analysis?: {
    brands_mentioned: string[];
    brand_visually_imitated?: string | null;
    domain_impersonation_suspected: boolean;
    domain_ownership_verified: boolean;
    verified_brand?: string | null;
    explanation: string;
  };
  findings: Array<{
    finding_id: string;
    indicator_type: string;
    severity: "info" | "low" | "medium" | "high" | "critical";
    confidence?: number | null;
    evidence_source: string;
    observed_element: string;
    explanation: string;
    related_form_id?: string | null;
    destination_hostname?: string | null;
  }>;
  threat_intelligence?: {
    status?: string;
    matches?: string[];
  };
  plain_language_summary?: WebsiteIntelligencePlainSummary;
  limitations?: string[];
}

export interface WebsiteInspectionReport {
  status: "completed" | "unable_to_inspect";
  verdict: InspectorVerdict;
  risk_score: number | null;
  detection_confidence?: number | null;
  model_probability?: number | null;
  confidence_calibration_status?: string;
  confidence_level: string;
  confidence_score?: number | null;
  inspection_completeness?: "complete" | "partial" | "incomplete" | "failed";
  static_html_status?: "COMPLETE" | "PARTIAL" | "FAILED";
  overall_inspection_status?: "COMPLETE" | "PARTIAL" | "FAILED";
  dimension_statuses?: Record<string, string>;
  completeness_reason?: string;
  response_truncated?: boolean;
  response_fetch_complete?: boolean;
  static_html_analysis_complete?: boolean;
  dynamic_content_inspected?: boolean;
  threat_intel_status?: "checked_no_match" | "matched_threat" | "match_found" | "unavailable" | "not_checked";
  challenge_detected?: boolean;
  challenge_type?: string | null;
  cross_domain_redirect?: boolean;
  verification_status?: string;
  ground_truth_status?: string;
  inspected_at: string;
  url: string;
  final_url?: string;
  website_name?: string;
  domain_info?: {
    domain: string;
    is_official_brand: boolean;
    http_status: number;
    is_https: boolean;
  };
  redirects?: Array<{ from: string; to: string; status: number }>;
  sections: {
    url_domain: FindingDetail[];
    website_content: FindingDetail[];
    login_forms: FindingDetail[];
    payment: FindingDetail[];
    behaviour: FindingDetail[];
    ai_analysis: FindingDetail[];
  };
  intelligence?: WebsiteIntelligencePayload;
  error?: string;
  note?: string;
}

const PROGRESS_STAGES = [
  "Validating website URL",
  "Checking domain and reputation",
  "Safely loading the website",
  "Analysing website content",
  "Inspecting forms and payment requests",
  "Running AI detection",
  "Preparing the safety report",
];

const SECTION_META: Array<{ key: keyof WebsiteInspectionReport["sections"]; title: string }> = [
  { key: "url_domain", title: "A. URL and Domain Analysis" },
  { key: "website_content", title: "B. Website Content Analysis" },
  { key: "login_forms", title: "C. Login and Form Analysis" },
  { key: "payment", title: "D. Payment Analysis" },
  { key: "behaviour", title: "E. Behaviour Analysis" },
  { key: "ai_analysis", title: "F. AI Analysis" },
];

function verdictColor(verdict: InspectorVerdict): string {
  switch (verdict) {
    case "CRITICAL RISK": return "#ef4444";
    case "HIGH RISK": return "#f97316";
    case "SUSPICIOUS": return "#f59e0b";
    case "LOW RISK": return "#38bdf8";
    case "SAFE SIGNALS DETECTED": return "#10b981";
    case "UNVERIFIED_INCOMPLETE": return "#f59e0b";
    default: return "#64748b";
  }
}

export type CoverageCheckStatus =
  | "Completed"
  | "Partial"
  | "Not inspected"
  | "Unavailable"
  | "No known threat match"
  | "Not confirmed"
  | "Failed"
  | "Not applicable";

export interface CoverageCheckItem {
  label: string;
  status: CoverageCheckStatus;
}

function mapDimensionStatus(raw?: string): CoverageCheckStatus {
  switch ((raw || "").toUpperCase()) {
    case "COMPLETED":
      return "Completed";
    case "PARTIAL":
      return "Partial";
    case "UNAVAILABLE":
      return "Unavailable";
    case "NOT_SUPPORTED":
      return "Not applicable";
    case "FAILED":
      return "Failed";
    case "NOT_INSPECTED":
    case "NOT_ENABLED":
    default:
      return "Not inspected";
  }
}

export function buildInspectionCoverageBreakdown(report: WebsiteInspectionReport): CoverageCheckItem[] {
  const isFailed = report.status === "unable_to_inspect" || report.inspection_completeness === "failed" || Boolean(report.error);
  const httpStatus = report.domain_info?.http_status;
  const dims = report.dimension_statuses;

  if (dims && Object.keys(dims).length > 0) {
    const tiRaw = (dims.threat_intelligence || "").toUpperCase();
    const tiStatus: CoverageCheckStatus =
      tiRaw === "COMPLETED"
        ? report.threat_intel_status === "matched_threat" || report.threat_intel_status === "match_found"
          ? "Completed"
          : "No known threat match"
        : mapDimensionStatus(dims.threat_intelligence);

    const urlAnalysisStatus: CoverageCheckStatus = isFailed
      ? "Failed"
      : report.domain_info?.domain
        ? "Completed"
        : "Not inspected";

    const httpsStatus: CoverageCheckStatus = isFailed
      ? "Failed"
      : typeof report.domain_info?.is_https === "boolean"
        ? "Completed"
        : "Not inspected";

    return [
      { label: "Website reachability", status: mapDimensionStatus(dims.website_reachability) },
      { label: "HTTPS status", status: httpsStatus },
      { label: "Redirect handling", status: mapDimensionStatus(dims.redirect_handling) },
      { label: "Static URL and domain analysis", status: urlAnalysisStatus },
      { label: "Threat-intelligence lookup", status: tiStatus },
      { label: "Static HTML analysis", status: mapDimensionStatus(dims.static_html_analysis) },
      { label: "Forms and submission destinations", status: mapDimensionStatus(dims.forms_and_destinations) },
      { label: "Dynamic JavaScript-rendered content", status: mapDimensionStatus(dims.dynamic_javascript) },
    ];
  }

  const reachability: CoverageCheckStatus = isFailed
    ? "Failed"
    : typeof httpStatus === "number" && httpStatus > 0
      ? httpStatus >= 400
        ? "Partial"
        : "Completed"
      : "Not inspected";

  const httpsStatus: CoverageCheckStatus = isFailed
    ? "Failed"
    : typeof report.domain_info?.is_https === "boolean"
      ? "Completed"
      : "Not inspected";

  const redirectHandling: CoverageCheckStatus = isFailed
    ? "Failed"
    : Array.isArray(report.redirects) && Boolean(report.final_url)
      ? "Completed"
      : "Not inspected";

  const hasConfirmedThreatIntelEvidence =
    Array.isArray(report.sections?.url_domain) &&
    report.sections.url_domain.some((f) => f.what === "KNOWN_THREAT_INTEL" || /threat\s*intelligence/i.test(f.source || ""));

  const staticUrlAndThreatIntel: CoverageCheckStatus = isFailed
    ? "Not inspected"
    : report.threat_intel_status === "matched_threat" ||
        report.threat_intel_status === "match_found" ||
        hasConfirmedThreatIntelEvidence
      ? "Completed"
      : report.threat_intel_status === "checked_no_match"
        ? "No known threat match"
        : report.threat_intel_status === "unavailable"
          ? "Unavailable"
          : report.threat_intel_status === "not_checked"
            ? "Not inspected"
            : "Not confirmed";

  const hasNegativeStaticEvidence =
    report.static_html_analysis_complete === false ||
    report.response_truncated === true ||
    report.response_fetch_complete === false;

  const staticHtmlAnalysis: CoverageCheckStatus = isFailed
    ? "Failed"
    : report.response_truncated === true ||
        report.inspection_completeness === "partial" ||
        (report.inspection_completeness === "complete" && report.static_html_analysis_complete === false)
      ? "Partial"
      : report.static_html_analysis_complete === true &&
          !hasNegativeStaticEvidence &&
          (report.inspection_completeness === "complete" || report.inspection_completeness === undefined)
        ? "Completed"
        : "Not inspected";

  const dynamicJsContent: CoverageCheckStatus = report.dynamic_content_inspected === true ? "Completed" : "Not inspected";

  return [
    { label: "Website reachability", status: reachability },
    { label: "HTTPS status", status: httpsStatus },
    { label: "Redirect handling", status: redirectHandling },
    { label: "Static URL and threat-intelligence checks", status: staticUrlAndThreatIntel },
    { label: "Static HTML analysis", status: staticHtmlAnalysis },
    { label: "Dynamic JavaScript-rendered content", status: dynamicJsContent },
  ];
}

export function classifyIncompleteExplanation(report: WebsiteInspectionReport): {
  category: "fetch_failed" | "access_restricted" | "http_error" | "reachable_minimal_or_dynamic" | "complete";
  headline: string;
  detail: string;
} {
  const reason = report.completeness_reason || report.error || "";
  const httpStatus = report.domain_info?.http_status;

  if (report.status === "unable_to_inspect" || report.inspection_completeness === "failed" || Boolean(report.error)) {
    return {
      category: "fetch_failed",
      headline: "Website could not be reached for inspection.",
      detail: reason || "The inspection could not connect to or retrieve a response from the website.",
    };
  }

  if (httpStatus === 401 || httpStatus === 403 || Boolean(report.challenge_detected)) {
    return {
      category: "access_restricted",
      headline: "Server responded, but access to page content was restricted.",
      detail: reason || "The server returned an HTTP access restriction or anti-bot challenge, preventing full content inspection.",
    };
  }

  if (typeof httpStatus === "number" && httpStatus >= 400) {
    return {
      category: "http_error",
      headline: `Server responded with HTTP ${httpStatus}:`,
      detail: reason || "The server returned an HTTP error response, preventing complete content inspection.",
    };
  }

  if (
    report.verdict === "UNVERIFIED_INCOMPLETE" ||
    report.inspection_completeness === "partial" ||
    report.inspection_completeness === "incomplete" ||
    report.response_truncated
  ) {
    const headline = report.response_truncated
      ? "Reachable, but response was truncated:"
      : /\b(?:spa|javascript|script-loader)\b/i.test(reason)
        ? "Reachable, but minimally inspectable / JavaScript-rendered:"
        : "Reachable, but static content was insufficient for full verification:";
    return {
      category: "reachable_minimal_or_dynamic",
      headline,
      detail:
        reason ||
        "The website responded, but insufficient readable content or dynamic browser content prevented complete verification. Insufficient evidence is not proof of maliciousness or safety.",
    };
  }

  return {
    category: "complete",
    headline: "Static HTML inspection complete:",
    detail: reason || "Static HTML response fully fetched and parsed; dynamic browser-rendered JavaScript content was not inspected.",
  };
}

const LOCAL_INTEL_URL = (import.meta as any).env?.VITE_WEBSITE_INTEL_URL || "http://127.0.0.1:8790";

export function adaptIntelligenceToReport(intel: WebsiteIntelligencePayload & { inspected_at: string; risk: { score: number | null; verdict: InspectorVerdict; explanation: string } }): WebsiteInspectionReport {
  const statusMap: Record<string, "complete" | "partial" | "incomplete" | "failed"> = {
    COMPLETE_STATIC: "complete",
    COMPLETE_WITH_DYNAMIC_CONTENT: "complete",
    PARTIAL: "partial",
    TRUNCATED: "partial",
    AUTHENTICATION_REQUIRED: "incomplete",
    CAPTCHA_PROTECTED: "incomplete",
    UNSUPPORTED_CONTENT: "incomplete",
    BLOCKED: "failed",
    UNREACHABLE: "failed",
    FAILED: "failed",
  };
  const overallMap: Record<string, "complete" | "partial" | "failed"> = {
    COMPLETE: "complete",
    PARTIAL: "partial",
    FAILED: "failed",
  };
  const overallStatus = intel.inspection.overall_inspection_status;
  const staticStatus =
    intel.inspection.static_html_status ||
    (intel.inspection.static_html_analysis_complete
      ? "COMPLETE"
      : intel.risk.verdict === "UNABLE TO INSPECT"
        ? "FAILED"
        : "PARTIAL");
  const compState = overallStatus
    ? overallMap[overallStatus] || "partial"
    : statusMap[intel.inspection.inspection_completeness] || "partial";
  const isUnable = intel.risk.verdict === "UNABLE TO INSPECT";

  const rawTiStatus = intel.threat_intelligence?.status;
  const validTiStatuses = new Set(["checked_no_match", "matched_threat", "match_found", "unavailable", "not_checked"]);
  const threatIntelStatus =
    rawTiStatus && validTiStatuses.has(rawTiStatus)
      ? (rawTiStatus as WebsiteInspectionReport["threat_intel_status"])
      : undefined;

  const mappedRedirects = Array.isArray(intel.website.redirects)
    ? intel.website.redirects.map((r) => ({
        from: r.from_url ?? r.from ?? "",
        to: r.to_url ?? r.to ?? "",
        status: r.status_code ?? r.status ?? 0,
      }))
    : undefined;

  const toFinding = (f: WebsiteIntelligencePayload["findings"][number]): FindingDetail => ({
    what: f.indicator_type,
    why_it_matters: f.explanation,
    evidence: f.observed_element,
    source: f.evidence_source,
    confidence: typeof f.confidence === "number" ? `${Math.round(f.confidence * 100)}%` : "Deterministic",
    recommended_action: f.severity === "critical" || f.severity === "high"
      ? "Do not submit credentials, OTPs, or payment details."
      : "Review the observed metadata before proceeding.",
    severity: f.severity,
  });

  const formFindings = intel.findings.filter((f) => f.related_form_id || f.indicator_type.includes("FORM") || f.indicator_type.includes("COLLECTION")).map(toFinding);
  const contentFindings = intel.findings.filter((f) => f.evidence_source === "context_analyzer").map(toFinding);
  const urlFindings = intel.findings.filter((f) => f.evidence_source === "brand_analyzer").map(toFinding);
  const behaviourFindings = intel.findings.filter((f) => f.evidence_source === "js_analyzer" || f.evidence_source === "iframe_analyzer").map(toFinding);

  return {
    status: isUnable ? "unable_to_inspect" : "completed",
    verdict: intel.risk.verdict,
    risk_score: intel.risk.score,
    confidence_level: "deterministic",
    inspection_completeness: compState,
    static_html_status: staticStatus,
    overall_inspection_status: overallStatus || (compState === "complete" ? "COMPLETE" : compState === "failed" ? "FAILED" : "PARTIAL"),
    dimension_statuses: intel.inspection.dimension_statuses,
    completeness_reason: intel.inspection.completeness_reason,
    response_truncated: intel.inspection.response_truncated,
    response_fetch_complete: intel.inspection.response_fetch_complete,
    static_html_analysis_complete: intel.inspection.static_html_analysis_complete,
    dynamic_content_inspected: intel.inspection.dynamic_content_inspected,
    threat_intel_status: threatIntelStatus,
    inspected_at: intel.inspected_at,
    url: intel.website.submitted_url,
    final_url: intel.website.final_url || undefined,
    website_name: intel.website.title || intel.website.hostname || intel.website.submitted_url,
    domain_info: {
      domain: intel.website.registrable_domain || intel.website.hostname || "",
      is_official_brand: Boolean(intel.brand_analysis?.domain_ownership_verified),
      http_status: intel.website.http_status || 0,
      is_https: Boolean(intel.website.is_https),
    },
    redirects: mappedRedirects,
    sections: {
      url_domain: urlFindings,
      website_content: contentFindings,
      login_forms: formFindings,
      payment: [],
      behaviour: behaviourFindings,
      ai_analysis: [],
    },
    intelligence: intel,
    error: isUnable ? intel.risk.explanation : undefined,
  };
}

export const WebsiteInspector: React.FC<{ userId: string }> = () => {
  const [urlInput, setUrlInput] = useState("");
  const [includeDynamic, setIncludeDynamic] = useState(false);
  const [inspecting, setInspecting] = useState(false);
  const [stageIndex, setStageIndex] = useState<number>(-1);
  const [errorMsg, setErrorMsg] = useState("");
  const [report, setReport] = useState<WebsiteInspectionReport | null>(null);
  const [openForms, setOpenForms] = useState<Record<string, boolean>>({});
  const [openSections, setOpenSections] = useState<Record<string, boolean>>({
    url_domain: true,
    website_content: true,
    login_forms: true,
    payment: false,
    behaviour: false,
    ai_analysis: true,
  });
  const [copied, setCopied] = useState(false);

  const validateUrlClient = (raw: string): string | null => {
    const trimmed = raw.trim();
    if (!trimmed) return "Please enter a website URL to inspect.";
    try {
      const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
      const u = new URL(candidate);
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        return "Only HTTP and HTTPS URLs are supported.";
      }
      return null;
    } catch {
      return "Please enter a valid website URL (e.g., https://example.com).";
    }
  };

  const runInspection = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const validationErr = validateUrlClient(urlInput);
    if (validationErr) {
      setErrorMsg(validationErr);
      return;
    }

    const targetUrl = /^https?:\/\//i.test(urlInput.trim()) ? urlInput.trim() : `https://${urlInput.trim()}`;
    setErrorMsg("");
    setReport(null);
    setCopied(false);
    setInspecting(true);
    setStageIndex(0);

    try {
      setStageIndex(1);
      let data: WebsiteInspectionReport | null = null;
      let edgeErr: { code: string; message: string } | null = null;

      // Try local Website Intelligence FastAPI service first if available, else fallback to Supabase Edge Function
      try {
        const localCtrl = new AbortController();
        const localTimer = setTimeout(() => localCtrl.abort(), 12000);
        const localRes = await fetch(`${LOCAL_INTEL_URL}/v1/inspect`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: targetUrl, include_dynamic: includeDynamic }),
          signal: localCtrl.signal,
        });
        clearTimeout(localTimer);
        if (localRes.ok) {
          const intelJson = await localRes.json();
          if (intelJson && intelJson.schema_version === "1.0") {
            data = adaptIntelligenceToReport(intelJson);
          }
        }
      } catch {
        // Local service not running; fall through to Supabase Edge Function
      }

      if (!data) {
        const res = await invokeEdgeFunction<WebsiteInspectionReport>("inspect-website", {
          url: targetUrl,
          allow_ai: true,
        });
        data = res.data;
        edgeErr = res.error;
      }

      if (edgeErr) {
        throw new Error(`[${edgeErr.code}] ${edgeErr.message}`);
      }

      if (!data || !data.verdict) {
        throw new Error("Invalid response from Website Inspector backend.");
      }

      if (data.status === "unable_to_inspect" || data.verdict === "UNABLE TO INSPECT") {
        setStageIndex(-1);
        setReport(data);
        setErrorMsg(data.error || "Unable to safely inspect this website.");
      } else {
        setStageIndex(PROGRESS_STAGES.length - 1);
        setReport(data);
      }
    } catch (err: unknown) {
      setStageIndex(-1);
      setErrorMsg(err instanceof Error ? err.message : "Inspection failed. Please retry.");
    } finally {
      setInspecting(false);
    }
  };

  const handleCopyReport = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setErrorMsg("Clipboard copy unavailable in this browser context.");
    }
  };

  const handleExportReport = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `scamshield-inspection-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const toggleSection = (key: string) => {
    setOpenSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
      <div className="card">
        <h2 style={{ fontSize: "20px", fontWeight: "800", color: "var(--text-main)", margin: "0 0 6px 0" }}>
          🌐 Website Safety Inspector
        </h2>
        <p style={{ color: "var(--text-muted)", fontSize: "13.5px", margin: "0 0 18px 0" }}>
          Inspect a website with ScamShield AI before trusting it.
        </p>

        <form onSubmit={runInspection} style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
          <input
            type="text"
            className="input-field"
            style={{ flex: "1 1 320px" }}
            placeholder="https://example.com/login"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            aria-label="Website URL to inspect"
          />
          <button type="submit" className="btn btn-primary" disabled={inspecting}>
            {inspecting ? "Inspecting…" : "Inspect Website"}
          </button>
        </form>
        <label style={{ display: "inline-flex", alignItems: "center", gap: "8px", marginTop: "10px", fontSize: "12.5px", color: "var(--text-muted)", cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={includeDynamic}
            onChange={(e) => setIncludeDynamic(e.target.checked)}
          />
          Enable sandboxed dynamic JavaScript inspection (when local Playwright runtime is available)
        </label>

        {errorMsg && (
          <div
            role="alert"
            style={{
              marginTop: "14px",
              padding: "12px 14px",
              borderRadius: "8px",
              background: "rgba(239, 68, 68, 0.14)",
              border: "1px solid #ef4444",
              color: "#fecaca",
              fontSize: "13px",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: "12px",
            }}
          >
            <span>⚠️ {errorMsg}</span>
            <button type="button" className="btn btn-secondary" onClick={() => runInspection()}>
              Retry
            </button>
          </div>
        )}

        {inspecting && (
          <div style={{ marginTop: "16px", padding: "14px", borderRadius: "8px", background: "rgba(15, 23, 42, 0.6)", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: "12.5px", fontWeight: "700", color: "#38bdf8", marginBottom: "8px" }}>
              Inspection Progress
            </div>
            <div style={{ display: "grid", gap: "6px" }}>
              {PROGRESS_STAGES.map((label, idx) => (
                <div key={label} style={{ fontSize: "12.5px", color: idx <= stageIndex ? "#e2e8f0" : "#64748b" }}>
                  {idx < stageIndex ? "✓" : idx === stageIndex ? "⏳" : "○"} {idx + 1}. {label}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {!inspecting && !report && !errorMsg && (
        <div className="card" style={{ textAlign: "center", padding: "36px 20px", color: "var(--text-muted)", fontSize: "13.5px" }}>
          Enter any HTTP/HTTPS URL above to run an isolated SSRF-protected inspection covering domain structure, content, login forms, payment links, redirects, and AI signals.
        </div>
      )}

      {report && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "12px", marginBottom: "16px" }}>
            <div>
              <span
                style={{
                  display: "inline-block",
                  padding: "4px 12px",
                  borderRadius: "999px",
                  fontSize: "12px",
                  fontWeight: "800",
                  background: verdictColor(report.verdict),
                  color: "#0f172a",
                }}
              >
                {report.verdict}
              </span>
              <h3 style={{ fontSize: "17px", fontWeight: "700", color: "var(--text-main)", margin: "10px 0 4px 0" }}>
                {report.website_name || report.url}
              </h3>
              <div style={{ fontSize: "12.5px", color: "var(--text-muted)", wordBreak: "break-all" }}>
                {report.final_url || report.url}
              </div>
              {(report.verdict === "UNVERIFIED_INCOMPLETE" ||
                report.inspection_completeness === "incomplete" ||
                report.inspection_completeness === "partial" ||
                report.inspection_completeness === "failed" ||
                report.response_truncated ||
                report.status === "unable_to_inspect") && (() => {
                const exp = classifyIncompleteExplanation(report);
                return (
                  <div
                    role="status"
                    style={{
                      marginTop: "10px",
                      padding: "8px 12px",
                      borderRadius: "8px",
                      background: "var(--risk-medium-bg)",
                      border: "1px solid var(--risk-medium-border)",
                      color: "var(--risk-medium-text)",
                      fontSize: "12px",
                    }}
                  >
                    <strong>{exp.headline}</strong> {exp.detail}
                  </div>
                );
              })()}
            </div>

            <div style={{ display: "flex", gap: "8px" }}>
              <button type="button" className="btn btn-secondary" onClick={handleCopyReport}>
                {copied ? "✓ Copied" : "Copy Report"}
              </button>
              <button type="button" className="btn btn-secondary" onClick={handleExportReport}>
                Export JSON
              </button>
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))", gap: "12px", marginBottom: "16px" }}>
            <div style={{ padding: "10px 12px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
              <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Risk Score</div>
              <div style={{ fontSize: "20px", fontWeight: "800", color: "var(--text-main)" }}>
                {report.risk_score !== null ? `${report.risk_score}/100` : "Unavailable"}
              </div>
              <div style={{ fontSize: "10.5px", color: "var(--text-muted)", marginTop: "2px" }}>
                Heuristic &amp; rule severity score
              </div>
            </div>

            {typeof report.model_probability === "number" ? (
              <div style={{ padding: "10px 12px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Model Confidence</div>
                <div style={{ fontSize: "14px", fontWeight: "700", color: "var(--text-main)" }}>
                  {typeof report.detection_confidence === "number"
                    ? `${report.confidence_level.toUpperCase()} (${report.detection_confidence}%)`
                    : `${(report.model_probability * 100).toFixed(1)}% (Uncalibrated)`}
                </div>
                <div style={{ fontSize: "10.5px", color: "var(--text-muted)", marginTop: "2px" }}>
                  {report.confidence_calibration_status || "uncalibrated_model_score"} · {new Date(report.inspected_at).toLocaleTimeString()}
                </div>
              </div>
            ) : (
              <div style={{ padding: "10px 12px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Detection Method</div>
                <div style={{ fontSize: "13px", fontWeight: "600", color: "var(--text-main)" }}>
                  Analysis performed using deterministic security rules.
                </div>
                <div style={{ fontSize: "10.5px", color: "var(--text-muted)", marginTop: "2px" }}>
                  {new Date(report.inspected_at).toLocaleTimeString()}
                </div>
              </div>
            )}

            <div style={{ padding: "10px 12px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
              <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Inspection Completeness</div>
              <div style={{ fontSize: "14px", fontWeight: "700", color: report.inspection_completeness !== "complete" || report.response_truncated ? "var(--risk-medium-text)" : "var(--text-main)" }}>
                {report.response_truncated
                  ? "OVERALL: PARTIAL (TRUNCATED)"
                  : report.overall_inspection_status
                    ? `OVERALL: ${report.overall_inspection_status}`
                    : report.inspection_completeness === "complete"
                      ? "COMPLETE (STATIC HTML)"
                      : (report.inspection_completeness || (report.status === "completed" ? "complete" : "failed")).toUpperCase()}
              </div>
              <div style={{ fontSize: "10.5px", color: "var(--text-sub)", marginTop: "2px" }}>
                Static HTML:{" "}
                <strong>
                  {report.static_html_status ||
                    (report.static_html_analysis_complete === true
                      ? "COMPLETE"
                      : report.status === "unable_to_inspect"
                        ? "FAILED"
                        : "PARTIAL")}
                </strong>
              </div>
              <div style={{ fontSize: "10.5px", color: "var(--text-muted)", marginTop: "2px" }}>
                {report.dynamic_content_inspected
                  ? "Dynamic browser content inspected"
                  : "Dynamic browser content not inspected"}
              </div>
              {report.challenge_detected && (
                <div style={{ fontSize: "10.5px", color: "var(--risk-medium-text)", marginTop: "2px" }}>
                  Challenge: {report.challenge_type || "detected"}
                </div>
              )}
            </div>

            {report.ground_truth_status && report.ground_truth_status !== "unreviewed" ? (
              <div style={{ padding: "10px 12px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Human Ground Truth</div>
                <div style={{ fontSize: "13px", fontWeight: "700", color: "var(--risk-safe-text)" }}>
                  {report.ground_truth_status.toUpperCase()}
                </div>
              </div>
            ) : (
              <div style={{ padding: "10px 12px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Verification</div>
                <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                  Verification is not available for this result.
                </div>
              </div>
            )}
          </div>

          {report.risk_score === 0 && report.verdict === "UNVERIFIED_INCOMPLETE" && (
            <div style={{ marginBottom: "14px", padding: "10px 12px", borderRadius: "6px", background: "var(--risk-low-bg)", border: "1px solid var(--risk-low-border)", color: "var(--risk-low-text)", fontSize: "12.5px" }}>
              0/100 means no risk indicators were observed in the inspected content. It does not mean the website has been verified safe.
            </div>
          )}

          {report.risk_score === 0 && report.verdict !== "UNVERIFIED_INCOMPLETE" && (
            <div style={{ marginBottom: "14px", padding: "10px 12px", borderRadius: "6px", background: "var(--risk-low-bg)", border: "1px solid var(--risk-low-border)", color: "var(--risk-low-text)", fontSize: "12.5px" }}>
              0/100 means no risk indicators were scored within the inspected scope. It does not certify the website as legitimate or harmless.
            </div>
          )}

          {report.inspection_completeness && report.inspection_completeness !== "complete" && (
            <div style={{ marginBottom: "14px", padding: "10px 12px", borderRadius: "6px", background: "var(--risk-medium-bg)", border: "1px solid var(--risk-medium-border)", color: "var(--risk-medium-text)", fontSize: "12.5px" }}>
              Incomplete inspections are never treated as malicious solely due to missing content.
            </div>
          )}

          <div style={{ marginBottom: "16px", padding: "12px 14px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: "12px", fontWeight: "700", color: "var(--text-main)", marginBottom: "8px" }}>
              Checks Completed vs. Not Inspected
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "6px 14px" }}>
              {buildInspectionCoverageBreakdown(report).map((item) => (
                <div key={item.label} style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", color: "var(--text-sub)" }}>
                  <span>{item.label}</span>
                  <span style={{ fontWeight: "700", color: item.status === "Completed" ? "var(--risk-safe-text)" : item.status === "No known threat match" ? "var(--risk-low-text)" : item.status === "Failed" ? "var(--risk-critical-text)" : item.status === "Partial" || item.status === "Unavailable" ? "var(--risk-medium-text)" : "var(--text-muted)" }}>
                    {item.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {report.verdict === "SAFE SIGNALS DETECTED" && (
            <p style={{ fontSize: "12px", color: "var(--text-muted)", marginBottom: "14px" }}>
              ℹ️ Note: SAFE SIGNALS DETECTED means no malicious indicators were observed during this inspection; it is not a guarantee that the website is harmless.
            </p>
          )}

          {report.redirects && report.redirects.length > 0 && (
            <div style={{ marginBottom: "14px", fontSize: "12.5px", color: "var(--text-sub)" }}>
              <strong>Redirect History ({report.redirects.length}):</strong>{" "}
              {report.redirects.map((r) => `${r.status} → ${r.to}`).join(" | ")}
            </div>
          )}

          {report.intelligence && (
            <div style={{ display: "flex", flexDirection: "column", gap: "14px", marginBottom: "18px" }}>
              {/* I. Final Plain-Language Explanation */}
              {report.intelligence.plain_language_summary && (
                <div style={{ padding: "14px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
                  <div style={{ fontSize: "13px", fontWeight: "700", color: "var(--risk-low-text)", marginBottom: "8px" }}>
                    Plain-Language Security Summary
                  </div>
                  <div style={{ display: "grid", gap: "6px", fontSize: "12.5px", color: "var(--text-sub)" }}>
                    <div><strong>What this website asks you to provide:</strong> {report.intelligence.plain_language_summary.what_website_asks}</div>
                    <div><strong>Where this information may be sent:</strong> {report.intelligence.plain_language_summary.where_info_sent}</div>
                    <div><strong>Why ScamShield considers this suspicious or not:</strong> {report.intelligence.plain_language_summary.why_suspicious_or_not}</div>
                    <div><strong>What ScamShield could not verify:</strong> {report.intelligence.plain_language_summary.what_could_not_be_verified}</div>
                  </div>
                </div>
              )}

              {/* B. Information Requested */}
              <div style={{ padding: "12px 14px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
                <div style={{ fontSize: "12.5px", fontWeight: "700", color: "var(--text-main)", marginBottom: "8px" }}>
                  Information Requested ({report.intelligence.sensitive_fields.filter((f) => f.category !== "UNKNOWN").length} classified fields)
                </div>
                {report.intelligence.sensitive_fields.filter((f) => f.category !== "UNKNOWN").length === 0 ? (
                  <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                    {report.dynamic_content_inspected
                      ? "No sensitive personal, credential, or payment fields were observed in the inspected DOM."
                      : "No sensitive fields were observed in the inspected static HTML. JavaScript-rendered fields and forms may not have been observed."}
                  </div>
                ) : (
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))", gap: "8px" }}>
                    {Object.entries(
                      report.intelligence.sensitive_fields
                        .filter((f) => f.category !== "UNKNOWN")
                        .reduce<Record<string, WebsiteIntelligenceSensitiveField[]>>((acc, f) => {
                          (acc[f.category] = acc[f.category] || []).push(f);
                          return acc;
                        }, {})
                    ).map(([cat, list]) => (
                      <div key={cat} style={{ padding: "8px 10px", borderRadius: "6px", background: "var(--bg-card)", border: "1px solid var(--border-subtle)", fontSize: "12px" }}>
                        <div style={{ fontWeight: "700", color: "var(--text-main)" }}>{cat.replace(/_/g, " ")} ({list.length})</div>
                        <div style={{ color: "var(--text-muted)", fontSize: "11px" }}>
                          {list.map((i) => i.label_or_description || i.field_name || i.input_type).slice(0, 3).join(", ")}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* C & D. Forms Discovered & Submission Destinations */}
              <div style={{ padding: "12px 14px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
                <div style={{ fontSize: "12.5px", fontWeight: "700", color: "var(--text-main)", marginBottom: "8px" }}>
                  Forms Discovered &amp; Submission Destinations ({report.intelligence.forms.length})
                </div>
                {report.intelligence.forms.length === 0 ? (
                  <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                    {report.dynamic_content_inspected
                      ? "No HTML <form> elements were observed in the inspected DOM."
                      : "No HTML <form> elements were observed in the inspected static HTML; JavaScript-rendered forms may not have been observed."}
                  </div>
                ) : (
                  <div style={{ display: "grid", gap: "8px" }}>
                    {report.intelligence.forms.map((frm) => {
                      const dest = report.intelligence?.submission_destinations.find((d) => d.form_identifier === frm.form_identifier);
                      const isExpanded = Boolean(openForms[frm.form_identifier]);
                      return (
                        <div key={frm.form_identifier} style={{ border: "1px solid var(--border-subtle)", borderRadius: "6px", overflow: "hidden" }}>
                          <button
                            type="button"
                            onClick={() => setOpenForms((prev) => ({ ...prev, [frm.form_identifier]: !prev[frm.form_identifier] }))}
                            style={{ width: "100%", textAlign: "left", padding: "8px 12px", background: "var(--bg-card)", color: "var(--text-main)", border: "none", cursor: "pointer", display: "flex", justifyContent: "space-between", fontSize: "12px", fontWeight: "700" }}
                          >
                            <span>Form #{frm.form_index + 1}: {frm.form_name || frm.form_id || frm.form_identifier} ({frm.http_method} → {dest?.destination_hostname || "same page"} · {dest?.classification || frm.origin_relationship})</span>
                            <span>{isExpanded ? "▾" : "▸"}</span>
                          </button>
                          {isExpanded && (
                            <div style={{ padding: "10px 12px", fontSize: "12px", color: "var(--text-sub)", display: "grid", gap: "6px" }}>
                              <div><strong>Action URL:</strong> {frm.action_url || "Current page"}</div>
                              {dest && <div><strong>Destination Assessment:</strong> {dest.explanation}</div>}
                              <div><strong>Inputs ({frm.inputs.length}):</strong> {frm.inputs.map((inp) => `${inp.associated_label || inp.name || inp.input_type} [${inp.input_type}]`).join(", ") || "None"}</div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* E. Embedded Forms & Iframes */}
              {report.intelligence.iframes.length > 0 && (
                <div style={{ padding: "12px 14px", borderRadius: "8px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)" }}>
                  <div style={{ fontSize: "12.5px", fontWeight: "700", color: "var(--text-main)", marginBottom: "6px" }}>
                    Embedded Forms &amp; Iframes ({report.intelligence.iframes.length})
                  </div>
                  <div style={{ display: "grid", gap: "6px", fontSize: "12px", color: "var(--text-sub)" }}>
                    {report.intelligence.iframes.map((ifr) => (
                      <div key={ifr.iframe_index}>
                        <strong>{ifr.provider || ifr.hostname || `Iframe #${ifr.iframe_index + 1}`}</strong> — {ifr.inspection_status}: {ifr.notes}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            {SECTION_META.map(({ key, title }) => {
              const items = report.sections?.[key] || [];
              const isOpen = Boolean(openSections[key]);
              return (
                <div key={key} style={{ border: "1px solid var(--border-subtle)", borderRadius: "8px", overflow: "hidden" }}>
                  <button
                    type="button"
                    onClick={() => toggleSection(key)}
                    style={{
                      width: "100%",
                      textAlign: "left",
                      padding: "10px 14px",
                      background: "var(--bg-surface)",
                      color: "var(--text-main)",
                      border: "none",
                      cursor: "pointer",
                      display: "flex",
                      justifyContent: "space-between",
                      fontWeight: "700",
                      fontSize: "13px",
                    }}
                  >
                    <span>{title} ({items.length})</span>
                    <span>{isOpen ? "▾" : "▸"}</span>
                  </button>
                  {isOpen && (
                    <div style={{ padding: "12px 14px", display: "grid", gap: "10px" }}>
                      {items.length === 0 ? (
                        <div style={{ fontSize: "12.5px", color: "var(--text-muted)" }}>
                          {(key === "login_forms" || key === "payment") &&
                          (report.response_truncated ||
                            report.inspection_completeness !== "complete" ||
                            report.dynamic_content_inspected === false)
                            ? "No findings observed in the inspected static slice; because full/dynamic DOM was not inspected, this does not prove no login or payment elements exist."
                            : "No findings recorded in this category."}
                        </div>
                      ) : (
                        items.map((f, idx) => (
                          <div key={idx} style={{ padding: "10px", borderRadius: "6px", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", fontSize: "12.5px", lineHeight: "1.5" }}>
                            <div style={{ fontWeight: "700", color: "var(--text-main)" }}>{f.what} ({f.severity.toUpperCase()} · {f.confidence})</div>
                            <div style={{ color: "var(--text-sub)" }}><strong>Why it matters:</strong> {f.why_it_matters}</div>
                            <div style={{ color: "var(--text-muted)" }}><strong>Evidence:</strong> {f.evidence} · <strong>Source:</strong> {f.source}</div>
                            <div style={{ color: "var(--risk-low-text)" }}><strong>Recommended Action:</strong> {f.recommended_action}</div>
                          </div>
                        ))
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <AiInsightsPanel
            module="website"
            verdict={report.verdict}
            riskScore={report.risk_score ?? undefined}
            contextLabel={report.final_url || report.url}
            evidence={{
              url: report.url,
              final_url: report.final_url,
              website_name: report.website_name,
              redirects: report.redirects,
              sections: report.sections,
            }}
          />
        </div>
      )}
    </div>
  );
};
