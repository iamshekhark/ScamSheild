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

export function buildInspectionCoverageBreakdown(report: WebsiteInspectionReport): CoverageCheckItem[] {
  const isFailed = report.status === "unable_to_inspect" || report.inspection_completeness === "failed" || Boolean(report.error);
  const httpStatus = report.domain_info?.http_status;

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

export const WebsiteInspector: React.FC<{ userId: string }> = () => {
  const [urlInput, setUrlInput] = useState("");
  const [inspecting, setInspecting] = useState(false);
  const [stageIndex, setStageIndex] = useState<number>(-1);
  const [errorMsg, setErrorMsg] = useState("");
  const [report, setReport] = useState<WebsiteInspectionReport | null>(null);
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
      const { data, error } = await invokeEdgeFunction<WebsiteInspectionReport>("inspect-website", {
        url: targetUrl,
        allow_ai: true,
      });

      if (error) {
        throw new Error(`[${error.code}] ${error.message}`);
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
              <h3 style={{ fontSize: "17px", fontWeight: "700", color: "#f8fafc", margin: "10px 0 4px 0" }}>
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
                      background: "rgba(245, 158, 11, 0.14)",
                      border: "1px solid rgba(245, 158, 11, 0.45)",
                      color: "#fde68a",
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
            <div style={{ padding: "10px 12px", borderRadius: "8px", background: "rgba(15, 23, 42, 0.5)" }}>
              <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Risk Score</div>
              <div style={{ fontSize: "20px", fontWeight: "800", color: "#f8fafc" }}>
                {report.risk_score !== null ? `${report.risk_score}/100` : "Unavailable"}
              </div>
              <div style={{ fontSize: "10.5px", color: "#94a3b8", marginTop: "2px" }}>
                Heuristic &amp; rule severity score
              </div>
            </div>

            {typeof report.model_probability === "number" ? (
              <div style={{ padding: "10px 12px", borderRadius: "8px", background: "rgba(15, 23, 42, 0.5)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Model Confidence</div>
                <div style={{ fontSize: "14px", fontWeight: "700", color: "#e2e8f0" }}>
                  {typeof report.detection_confidence === "number"
                    ? `${report.confidence_level.toUpperCase()} (${report.detection_confidence}%)`
                    : `${(report.model_probability * 100).toFixed(1)}% (Uncalibrated)`}
                </div>
                <div style={{ fontSize: "10.5px", color: "#94a3b8", marginTop: "2px" }}>
                  {report.confidence_calibration_status || "uncalibrated_model_score"} · {new Date(report.inspected_at).toLocaleTimeString()}
                </div>
              </div>
            ) : (
              <div style={{ padding: "10px 12px", borderRadius: "8px", background: "rgba(15, 23, 42, 0.5)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Detection Method</div>
                <div style={{ fontSize: "13px", fontWeight: "600", color: "#e2e8f0" }}>
                  Analysis performed using deterministic security rules.
                </div>
                <div style={{ fontSize: "10.5px", color: "#94a3b8", marginTop: "2px" }}>
                  {new Date(report.inspected_at).toLocaleTimeString()}
                </div>
              </div>
            )}

            <div style={{ padding: "10px 12px", borderRadius: "8px", background: "rgba(15, 23, 42, 0.5)" }}>
              <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Inspection Completeness</div>
              <div style={{ fontSize: "14px", fontWeight: "700", color: report.inspection_completeness !== "complete" || report.response_truncated ? "#fcd34d" : "#e2e8f0" }}>
                {report.response_truncated
                  ? "PARTIAL (TRUNCATED)"
                  : report.inspection_completeness === "complete"
                    ? "COMPLETE (STATIC HTML)"
                    : (report.inspection_completeness || (report.status === "completed" ? "complete" : "failed")).toUpperCase()}
              </div>
              <div style={{ fontSize: "10.5px", color: "#94a3b8", marginTop: "2px" }}>
                {report.dynamic_content_inspected
                  ? "Dynamic browser content inspected"
                  : "Dynamic browser content not inspected"}
              </div>
              {report.challenge_detected && (
                <div style={{ fontSize: "10.5px", color: "#fcd34d", marginTop: "2px" }}>
                  Challenge: {report.challenge_type || "detected"}
                </div>
              )}
            </div>

            {report.ground_truth_status && report.ground_truth_status !== "unreviewed" ? (
              <div style={{ padding: "10px 12px", borderRadius: "8px", background: "rgba(15, 23, 42, 0.5)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Human Ground Truth</div>
                <div style={{ fontSize: "13px", fontWeight: "700", color: "#34d399" }}>
                  {report.ground_truth_status.toUpperCase()}
                </div>
              </div>
            ) : (
              <div style={{ padding: "10px 12px", borderRadius: "8px", background: "rgba(15, 23, 42, 0.5)" }}>
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>Verification</div>
                <div style={{ fontSize: "12px", color: "#94a3b8" }}>
                  Verification is not available for this result.
                </div>
              </div>
            )}
          </div>

          {report.risk_score === 0 && report.verdict === "UNVERIFIED_INCOMPLETE" && (
            <div style={{ marginBottom: "14px", padding: "10px 12px", borderRadius: "6px", background: "rgba(56, 189, 248, 0.1)", border: "1px solid rgba(56, 189, 248, 0.35)", color: "#bae6fd", fontSize: "12.5px" }}>
              0/100 means no risk indicators were observed in the inspected content. It does not mean the website has been verified safe.
            </div>
          )}

          {report.inspection_completeness && report.inspection_completeness !== "complete" && (
            <div style={{ marginBottom: "14px", padding: "10px 12px", borderRadius: "6px", background: "rgba(245, 158, 11, 0.12)", border: "1px solid #f59e0b", color: "#fde68a", fontSize: "12.5px" }}>
              Incomplete inspections are never treated as malicious solely due to missing content.
            </div>
          )}

          <div style={{ marginBottom: "16px", padding: "12px 14px", borderRadius: "8px", background: "rgba(15, 23, 42, 0.5)", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: "12px", fontWeight: "700", color: "#cbd5e1", marginBottom: "8px" }}>
              Checks Completed vs. Not Inspected
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "6px 14px" }}>
              {buildInspectionCoverageBreakdown(report).map((item) => (
                <div key={item.label} style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", color: "#e2e8f0" }}>
                  <span>{item.label}</span>
                  <span style={{ fontWeight: "700", color: item.status === "Completed" ? "#34d399" : item.status === "No known threat match" ? "#38bdf8" : item.status === "Failed" ? "#f87171" : item.status === "Partial" || item.status === "Unavailable" ? "#fcd34d" : "#94a3b8" }}>
                    {item.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {report.verdict === "SAFE SIGNALS DETECTED" && (
            <p style={{ fontSize: "12px", color: "#94a3b8", marginBottom: "14px" }}>
              ℹ️ Note: SAFE SIGNALS DETECTED means no malicious indicators were observed during this inspection; it is not a guarantee that the website is harmless.
            </p>
          )}

          {report.redirects && report.redirects.length > 0 && (
            <div style={{ marginBottom: "14px", fontSize: "12.5px", color: "#cbd5e1" }}>
              <strong>Redirect History ({report.redirects.length}):</strong>{" "}
              {report.redirects.map((r) => `${r.status} → ${r.to}`).join(" | ")}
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
                      background: "rgba(30, 41, 59, 0.6)",
                      color: "#f8fafc",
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
                          <div key={idx} style={{ padding: "10px", borderRadius: "6px", background: "rgba(15, 23, 42, 0.55)", fontSize: "12.5px", lineHeight: "1.5" }}>
                            <div style={{ fontWeight: "700", color: "#f8fafc" }}>{f.what} ({f.severity.toUpperCase()} · {f.confidence})</div>
                            <div style={{ color: "#cbd5e1" }}><strong>Why it matters:</strong> {f.why_it_matters}</div>
                            <div style={{ color: "#94a3b8" }}><strong>Evidence:</strong> {f.evidence} · <strong>Source:</strong> {f.source}</div>
                            <div style={{ color: "#38bdf8" }}><strong>Recommended Action:</strong> {f.recommended_action}</div>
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
