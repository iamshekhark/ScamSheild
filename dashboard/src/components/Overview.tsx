import React, { useMemo, useState } from "react";
import type { ScanRecord } from "../lib/supabase";
import {
  extractMonitoredThreatSignatures,
  filterMonitoredSignatures,
  formatSignatureTimestamp,
  type CategorizedSignature,
  type MonitoredSignaturesSummary,
  type SignatureStatusFilter,
} from "../lib/threatSignatures";

export { extractMonitoredThreatSignatures };
export type { CategorizedSignature, MonitoredSignaturesSummary };

interface OverviewProps {
  scans: ScanRecord[];
  onNavigateHistory: (riskFilter?: string) => void;
  onOpenScanDetails?: (scanId: string) => void;
  onNavigateShadow?: () => void;
}

export const Overview: React.FC<OverviewProps> = ({
  scans,
  onNavigateHistory,
  onOpenScanDetails,
  onNavigateShadow,
}) => {
  const [signatureSearch, setSignatureSearch] = useState("");
  const [signatureStatusFilter, setSignatureStatusFilter] = useState<SignatureStatusFilter>("all");
  const [selectedSignatureFilter, setSelectedSignatureFilter] = useState<string>("all");
  const [expandedSignatureKeys, setExpandedSignatureKeys] = useState<Set<string>>(() => new Set());
  const [selectedRiskCategory, setSelectedRiskCategory] = useState<"phishing" | "payment" | "credential" | null>(null);
  const [gaugeMetricMode, setGaugeMetricMode] = useState<"clean" | "threat" | "rules">("clean");
  const total = scans.length;
  const critical = scans.filter((s) => s.risk_level === "critical").length;
  const high = scans.filter((s) => s.risk_level === "high").length;
  const medium = scans.filter((s) => s.risk_level === "medium").length;
  const low = scans.filter((s) => s.risk_level === "low").length;
  const safe = scans.filter((s) => (s as { risk_level: string }).risk_level === "safe").length;

  const threatCount = critical + high;
  const safeCount = low + safe;
  const threatRate = total > 0 ? Math.round((threatCount / total) * 100) : null;
  const safeHealthScore = threatRate !== null ? Math.max(0, 100 - threatRate) : null;

  // SVG Gauge calculation (0% fill when no scans exist)
  const radius = 64;
  const circumference = 2 * Math.PI * radius;

  const recent = scans.slice(0, 6);

  // Real category lists & counts derived strictly from recorded scans
  const phishingScanList = scans.filter(
    (s) =>
      (s.scan_type === "url" || s.scan_type === "email") &&
      (s.risk_level === "critical" || s.risk_level === "high" || s.risk_level === "medium")
  );
  const paymentThreatScanList = scans.filter(
    (s) =>
      s.id.startsWith("pay_") &&
      (s.risk_level === "critical" || s.risk_level === "high" || s.risk_level === "medium")
  );
  const credentialOtpScanList = scans.filter((s) =>
    (s.indicators || []).some((ind) =>
      /otp|credential|password|kyc|reverse_collect|impersonation/i.test(ind.indicator_type || ind.description || "")
    )
  );
  const phishingScans = phishingScanList.length;
  const paymentThreatScans = paymentThreatScanList.length;
  const credentialOtpScans = credentialOtpScanList.length;
  const activeCategoryScans =
    selectedRiskCategory === "phishing"
      ? phishingScanList
      : selectedRiskCategory === "payment"
        ? paymentThreatScanList
        : selectedRiskCategory === "credential"
          ? credentialOtpScanList
          : [];

  const phishingPct = total > 0 ? Math.round((phishingScans / total) * 100) : 0;
  const paymentPct = total > 0 ? Math.round((paymentThreatScans / total) * 100) : 0;
  const credentialPct = total > 0 ? Math.round((credentialOtpScans / total) * 100) : 0;

  const rulesOnlyCount = scans.filter((s) => s.detection_method === "rules").length;
  const hybridOrAiCount = scans.filter((s) => s.detection_method === "hybrid" || s.detection_method === "ai").length;

  // Gather categorized unique indicators across recorded scans (separating observed threats from unverified evidence)
  const signatureSummary = useMemo(() => extractMonitoredThreatSignatures(scans), [scans]);
  const allSignatureIds = useMemo(() => {
    const ids = new Set<string>();
    for (const s of signatureSummary.observedThreatSignatures) ids.add(s.id);
    for (const s of signatureSummary.unverifiedSignatures) ids.add(s.id);
    return Array.from(ids);
  }, [signatureSummary]);

  const filteredSignatures = useMemo(
    () =>
      filterMonitoredSignatures(signatureSummary, {
        searchQuery: signatureSearch,
        statusFilter: signatureStatusFilter,
        signatureFilter: selectedSignatureFilter,
      }),
    [signatureSummary, signatureSearch, signatureStatusFilter, selectedSignatureFilter]
  );

  const toggleSignatureExpanded = (key: string) => {
    setExpandedSignatureKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const clearSignatureFilters = () => {
    setSignatureSearch("");
    setSignatureStatusFilter("all");
    setSelectedSignatureFilter("all");
  };

  const handleOpenScan = (scanId: string | null) => {
    if (!scanId) return;
    if (onOpenScanDetails) {
      onOpenScanDetails(scanId);
    } else {
      onNavigateHistory();
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      {/* 4 Top Metric Cards (Interactive) */}
      <div className="grid-4">
        <button type="button" className="card interactive-card" onClick={() => onNavigateHistory("all")}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
            <span className="card-title">Total Audits Recorded</span>
            <span className="trend-pill">All vectors</span>
          </div>
          <div className="stat-value">{total}</div>
          <div className="stat-sub">URLs, websites, payments &amp; emails · View all →</div>
        </button>

        <button type="button" className="card interactive-card" onClick={() => onNavigateHistory("critical")}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
            <span className="card-title">Critical Blocked</span>
            <span className="trend-pill">Recorded</span>
          </div>
          <div className="stat-value" style={{ color: "#f87171" }}>{critical}</div>
          <div className="stat-sub">High-confidence threats in DB · Filter critical →</div>
        </button>

        <button type="button" className="card interactive-card" onClick={() => onNavigateHistory("high")}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
            <span className="card-title">Threat Exposure Rate</span>
            <span
              className="trend-pill"
              style={{
                background:
                  threatRate === null
                    ? "rgba(148, 163, 184, 0.15)"
                    : threatRate > 30
                      ? "rgba(239, 68, 68, 0.15)"
                      : "rgba(16, 185, 129, 0.15)",
                color: threatRate === null ? "#94a3b8" : threatRate > 30 ? "#f87171" : "#34d399",
              }}
            >
              {threatRate === null ? "No scans" : threatRate > 30 ? "Elevated" : "Observed"}
            </span>
          </div>
          <div className="stat-value" style={{ color: threatRate === null ? "#94a3b8" : threatRate > 30 ? "#fb923c" : "#34d399" }}>
            {threatRate !== null ? `${threatRate}%` : "N/A"}
          </div>
          <div className="stat-sub">
            {total > 0 ? `${threatCount}/${total} high or critical encounters →` : "No scans recorded yet"}
          </div>
        </button>

        <button type="button" className="card interactive-card" onClick={() => onNavigateHistory("low")}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
            <span className="card-title">Low-Risk / Clean Scans</span>
            <span className="trend-pill">Observed</span>
          </div>
          <div className="stat-value" style={{ color: safeCount > 0 ? "#34d399" : "#94a3b8" }}>{safeCount}</div>
          <div className="stat-sub">{low + safe} low/safe · {medium} medium risk →</div>
        </button>
      </div>

      {/* Security Health & Flag Detection Dual Cards */}
      <div className="grid-2">
        <div className="card" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: "16px" }}>
          <div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px", gap: "8px", flexWrap: "wrap" }}>
              <h3 style={{ fontSize: "15px", fontWeight: "700", color: "var(--text-main)", margin: 0 }}>
                Observed Scan Risk Summary
              </h3>
              <button
                type="button"
                className="badge badge-low"
                onClick={() => onNavigateHistory("all")}
                style={{ whiteSpace: "nowrap", flexShrink: 0, cursor: "pointer" }}
                title="View all recorded scans in Scan History"
              >
                {total > 0 ? `${total} recorded scans →` : "Awaiting scans"}
              </button>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "24px", flexWrap: "wrap", margin: "12px 0 16px 0" }}>
              {/* Interactive Radial Score Gauge */}
              {(() => {
                const rulesPct = total > 0 ? Math.round((rulesOnlyCount / total) * 100) : null;
                const activeScore =
                  gaugeMetricMode === "clean"
                    ? safeHealthScore
                    : gaugeMetricMode === "threat"
                      ? threatRate
                      : rulesPct;
                const activeLabel =
                  gaugeMetricMode === "clean"
                    ? "Clean Share"
                    : gaugeMetricMode === "threat"
                      ? "Threat Rate"
                      : "Rules Share";
                const activeOffset =
                  activeScore !== null ? circumference - (activeScore / 100) * circumference : circumference;
                const activeStroke =
                  activeScore === null
                    ? "var(--bg-surface)"
                    : gaugeMetricMode === "threat"
                      ? activeScore > 30
                        ? "#ef4444"
                        : "#fb923c"
                      : gaugeMetricMode === "rules"
                        ? "#38bdf8"
                        : activeScore > 70
                          ? "var(--accent-emerald)"
                          : activeScore > 40
                            ? "var(--accent-cyan)"
                            : "#ef4444";
                return (
                  <button
                    type="button"
                    className="radial-gauge-container"
                    onClick={() =>
                      setGaugeMetricMode((prev) =>
                        prev === "clean" ? "threat" : prev === "threat" ? "rules" : "clean"
                      )
                    }
                    title="Click to cycle gauge metric (Clean Share / Threat Rate / Rules Share)"
                    aria-label={`Observed metric: ${activeLabel} ${activeScore !== null ? `${activeScore}%` : "No Data"}. Click to switch metric.`}
                    style={{
                      background: "transparent",
                      border: "none",
                      padding: 0,
                      cursor: "pointer",
                    }}
                  >
                    <svg width="160" height="160" style={{ transform: "rotate(-90deg)" }}>
                      <circle
                        cx="80"
                        cy="80"
                        r={radius}
                        stroke="var(--bg-surface)"
                        strokeWidth="12"
                        fill="transparent"
                      />
                      <circle
                        cx="80"
                        cy="80"
                        r={radius}
                        stroke={activeStroke}
                        strokeWidth="12"
                        strokeDasharray={circumference}
                        strokeDashoffset={activeOffset}
                        strokeLinecap="round"
                        fill="transparent"
                        style={{ transition: "stroke-dashoffset 0.5s ease" }}
                      />
                    </svg>
                    <div className="radial-gauge-text">
                      <div className="radial-gauge-score" style={{ color: activeScore === null ? "#94a3b8" : undefined }}>
                        {activeScore !== null ? activeScore : "N/A"}
                      </div>
                      <div className="radial-gauge-label">{activeScore !== null ? activeLabel : "No Data"}</div>
                      <div style={{ fontSize: "9.5px", color: "var(--accent-cyan)", marginTop: "2px", fontWeight: 700 }}>
                        Click to cycle ↻
                      </div>
                    </div>
                  </button>
                );
              })()}

              {/* Interactive Category Breakdown Progress Bars */}
              <div style={{ flex: 1, minWidth: "180px", display: "flex", flexDirection: "column", gap: "6px" }}>
                <button
                  type="button"
                  className={`analytics-indicator-btn ${selectedRiskCategory === "phishing" ? "selected" : ""}`}
                  aria-pressed={selectedRiskCategory === "phishing"}
                  onClick={() => setSelectedRiskCategory((prev) => (prev === "phishing" ? null : "phishing"))}
                >
                  <div style={{ fontSize: "12px", color: "var(--text-sub)", display: "flex", justifyContent: "space-between" }}>
                    <span>Phishing &amp; Lookalikes</span>
                    <strong style={{ color: total === 0 ? "#94a3b8" : phishingScans > 0 ? "#f87171" : "#34d399" }}>
                      {total === 0 ? "No data" : `${phishingScans}/${total} (${phishingPct}%)`}
                    </strong>
                  </div>
                  <div className="progress-bar-bg" style={{ marginBottom: 0 }}>
                    <div className="progress-bar-fill" style={{ width: `${phishingPct}%`, background: "#ef4444" }} />
                  </div>
                </button>

                <button
                  type="button"
                  className={`analytics-indicator-btn ${selectedRiskCategory === "payment" ? "selected" : ""}`}
                  aria-pressed={selectedRiskCategory === "payment"}
                  onClick={() => setSelectedRiskCategory((prev) => (prev === "payment" ? null : "payment"))}
                >
                  <div style={{ fontSize: "12px", color: "var(--text-sub)", display: "flex", justifyContent: "space-between" }}>
                    <span>Payment / UPI Fraud</span>
                    <strong style={{ color: total === 0 ? "#94a3b8" : paymentThreatScans > 0 ? "#fb923c" : "#34d399" }}>
                      {total === 0 ? "No data" : `${paymentThreatScans}/${total} (${paymentPct}%)`}
                    </strong>
                  </div>
                  <div className="progress-bar-bg" style={{ marginBottom: 0 }}>
                    <div className="progress-bar-fill" style={{ width: `${paymentPct}%`, background: "#f59e0b" }} />
                  </div>
                </button>

                <button
                  type="button"
                  className={`analytics-indicator-btn ${selectedRiskCategory === "credential" ? "selected" : ""}`}
                  aria-pressed={selectedRiskCategory === "credential"}
                  onClick={() => setSelectedRiskCategory((prev) => (prev === "credential" ? null : "credential"))}
                >
                  <div style={{ fontSize: "12px", color: "var(--text-sub)", display: "flex", justifyContent: "space-between" }}>
                    <span>Credential / OTP Traps</span>
                    <strong style={{ color: total === 0 ? "#94a3b8" : credentialOtpScans > 0 ? "#f87171" : "#34d399" }}>
                      {total === 0 ? "No data" : `${credentialOtpScans}/${total} (${credentialPct}%)`}
                    </strong>
                  </div>
                  <div className="progress-bar-bg" style={{ marginBottom: 0 }}>
                    <div className="progress-bar-fill" style={{ width: `${credentialPct}%`, background: "#38bdf8" }} />
                  </div>
                </button>
              </div>
            </div>

            {selectedRiskCategory && (
              <div style={{ marginBottom: "12px", padding: "10px 12px", borderRadius: "8px", border: "1px solid var(--border-subtle)", background: "rgba(15, 23, 42, 0.4)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
                  <strong style={{ fontSize: "12px", color: "var(--text-main)" }}>
                    Matching Scans ({activeCategoryScans.length})
                  </strong>
                  <button type="button" className="btn btn-ghost" style={{ padding: "2px 8px", fontSize: "11px" }} onClick={() => setSelectedRiskCategory(null)}>
                    Close
                  </button>
                </div>
                {activeCategoryScans.length === 0 ? (
                  <div style={{ fontSize: "12px", color: "var(--text-dim)" }}>No recorded scans in this category.</div>
                ) : (
                  <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "flex", flexDirection: "column", gap: "6px" }}>
                    {activeCategoryScans.slice(0, 4).map((sc) => (
                      <li key={sc.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", fontSize: "12px" }}>
                        <span style={{ color: "var(--text-sub)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {sc.normalized_domain || sc.submitted_content} ({sc.risk_score}/100)
                        </span>
                        <button type="button" className="btn btn-ghost" style={{ padding: "2px 8px", fontSize: "11px", flexShrink: 0 }} onClick={() => handleOpenScan(sc.id)}>
                          Details →
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: "8px" }}>
              {[
                { label: "URL / Web", count: scans.filter((s) => s.scan_type === "url").length, filter: "all" },
                { label: "Email Scans", count: scans.filter((s) => s.scan_type === "email").length, filter: "all" },
                { label: "Msg / Pay", count: scans.filter((s) => s.scan_type === "message" || s.scan_type === "text" || s.scan_type === "screenshot").length, filter: "all" },
              ].map((vec) => (
                <button
                  key={vec.label}
                  type="button"
                  className="interactive-card"
                  onClick={() => onNavigateHistory(vec.filter)}
                  style={{
                    padding: "10px",
                    borderRadius: "8px",
                    border: "1px solid var(--border-subtle)",
                    background: "rgba(255, 255, 255, 0.02)",
                  }}
                >
                  <div style={{ fontSize: "10.5px", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: 700 }}>
                    {vec.label}
                  </div>
                  <div style={{ fontSize: "16px", fontWeight: 800, color: "var(--text-main)", marginTop: "2px" }}>
                    {vec.count}
                  </div>
                </button>
              ))}
            </div>

            <p style={{ margin: 0, fontSize: "12px", color: "var(--text-dim)", lineHeight: "1.5" }}>
              Computed strictly from persisted database scan records across your account. Click the gauge to cycle metrics or click any category bar to inspect matching scans.
            </p>
          </div>
        </div>

        {/* Right: Interactive Monitored Threat Signatures */}
        <div className="card" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
          <div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px", flexWrap: "wrap", gap: "8px" }}>
              <h3 style={{ fontSize: "15px", fontWeight: "700", color: "var(--text-main)", display: "flex", alignItems: "center", gap: "8px", margin: 0 }}>
                Monitored Threat Signatures
              </h3>
              <span style={{ fontSize: "11px", color: "var(--accent-cyan)", fontWeight: "600" }}>From recorded scans</span>
            </div>

            <p style={{ fontSize: "13px", color: "var(--text-muted)", marginBottom: "14px", lineHeight: "1.5" }}>
              Indicators reported by completed scans. Click any signature to inspect recorded evidence, timestamps, and associated scans.
            </p>

            {!signatureSummary.hasScans ? (
              <div className="empty-state" style={{ padding: "20px 12px", border: "1px dashed var(--border-subtle)", borderRadius: "10px", color: "var(--text-muted)" }}>
                No scans recorded yet. Run a scan to populate this panel.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
                {/* Filter & Search Bar */}
                <div className="signature-controls" role="search" aria-label="Filter monitored threat signatures">
                  <input
                    type="search"
                    className="input-field signature-search-input"
                    aria-label="Search signatures, scan IDs, or evidence"
                    placeholder="Search signatures, scan IDs, or targets…"
                    value={signatureSearch}
                    onChange={(e) => setSignatureSearch(e.target.value)}
                  />
                  <select
                    className="input-field signature-filter-select"
                    aria-label="Filter by evidence status"
                    value={signatureStatusFilter}
                    onChange={(e) => setSignatureStatusFilter(e.target.value as SignatureStatusFilter)}
                  >
                    <option value="all">All Statuses</option>
                    <option value="observed_threat">Observed Threats Only</option>
                    <option value="unverified_or_incomplete">Unverified / Incomplete Only</option>
                  </select>
                  <select
                    className="input-field signature-filter-select"
                    aria-label="Filter by signature identifier"
                    value={selectedSignatureFilter}
                    onChange={(e) => setSelectedSignatureFilter(e.target.value)}
                  >
                    <option value="all">All Signatures ({allSignatureIds.length})</option>
                    {allSignatureIds.map((id) => (
                      <option key={id} value={id}>{id}</option>
                    ))}
                  </select>
                  {filteredSignatures.hasActiveFilters && (
                    <button
                      type="button"
                      className="btn btn-ghost signature-clear-btn"
                      onClick={clearSignatureFilters}
                    >
                      Clear Filters
                    </button>
                  )}
                </div>

                {filteredSignatures.totalMatching === 0 ? (
                  <div className="empty-state" style={{ padding: "18px 12px", border: "1px dashed var(--border-subtle)", borderRadius: "10px", color: "var(--text-muted)", fontSize: "12.5px" }}>
                    <div style={{ marginBottom: "8px" }}>No signatures match the active search or filter criteria.</div>
                    {filteredSignatures.hasActiveFilters && (
                      <button type="button" className="btn btn-ghost" onClick={clearSignatureFilters}>
                        Clear Filters
                      </button>
                    )}
                  </div>
                ) : (
                  <>
                    {filteredSignatures.observed.length > 0 && (
                      <div>
                        <div style={{ fontSize: "11px", fontWeight: "700", color: "var(--text-sub)", marginBottom: "8px", textTransform: "uppercase", letterSpacing: "0.04em" }}>
                          Observed in Completed Scans ({filteredSignatures.observed.length})
                        </div>
                        <ul className="signature-list">
                          {filteredSignatures.observed.map((sig) => {
                            const key = `${sig.kind}::${sig.id}`;
                            const isExpanded = expandedSignatureKeys.has(key);
                            const panelId = `sig-panel-observed-${sig.id.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
                            return (
                              <li key={key} className={`signature-card ${isExpanded ? "expanded" : ""}`}>
                                <button
                                  type="button"
                                  className="signature-toggle"
                                  aria-expanded={isExpanded}
                                  aria-controls={panelId}
                                  onClick={() => toggleSignatureExpanded(key)}
                                >
                                  <span className="signature-toggle-main">
                                    <span className="detected-flag-chip">
                                      <span>{sig.id}</span>
                                      <span style={{ opacity: 0.85, fontSize: "11px" }}>×{sig.count}</span>
                                    </span>
                                    {sig.scanTypes.length > 0 && (
                                      <span className="signature-summary-meta">
                                        {sig.scanTypes.map((t) => t.toUpperCase()).join(", ")} · {sig.scanIds.length} {sig.scanIds.length === 1 ? "scan" : "scans"}
                                      </span>
                                    )}
                                  </span>
                                  <span className="signature-chevron" aria-hidden="true">
                                    {isExpanded ? "▾" : "▸"}
                                  </span>
                                </button>

                                {isExpanded && (
                                  <div id={panelId} role="region" aria-label={`${sig.id} recorded evidence`} className="signature-details">
                                    <div className="signature-meta-grid">
                                      <div>
                                        <span className="signature-meta-label">Signature ID</span>
                                        <span className="signature-meta-value">{sig.id}</span>
                                      </div>
                                      <div>
                                        <span className="signature-meta-label">Occurrences</span>
                                        <span className="signature-meta-value">{sig.count}</span>
                                      </div>
                                      <div>
                                        <span className="signature-meta-label">Associated Scans</span>
                                        <span className="signature-meta-value">
                                          {sig.scanIds.length > 0 ? sig.scanIds.join(", ") : "Scan ID unavailable"}
                                        </span>
                                      </div>
                                      {sig.severities.length > 0 && (
                                        <div>
                                          <span className="signature-meta-label">Recorded Severity</span>
                                          <span className="signature-meta-value" style={{ textTransform: "uppercase" }}>
                                            {sig.severities.join(", ")}
                                          </span>
                                        </div>
                                      )}
                                    </div>

                                    <ul className="signature-occurrence-list">
                                      {sig.occurrences.map((occ, occIdx) => (
                                        <li key={`${occ.scanId ?? "missing"}-${occIdx}`} className="signature-occurrence-item">
                                          <div className="signature-occurrence-header">
                                            <span style={{ fontWeight: 700, fontSize: "12px", color: "var(--text-main)", wordBreak: "break-all" }}>
                                              {occ.scanId ?? "Scan ID unavailable"}
                                            </span>
                                            <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", alignItems: "center" }}>
                                              {occ.scanType && (
                                                <span className="badge" style={{ background: "rgba(56, 189, 248, 0.12)", color: "var(--accent-cyan)", border: "1px solid rgba(56, 189, 248, 0.25)" }}>
                                                  {occ.scanType}
                                                </span>
                                              )}
                                              {occ.severity && (
                                                <span className={`badge badge-${occ.severity}`}>{occ.severity}</span>
                                              )}
                                              {occ.confidence !== null && (
                                                <span className="badge" style={{ background: "rgba(148, 163, 184, 0.14)", color: "var(--text-sub)", border: "1px solid var(--border-subtle)" }}>
                                                  Confidence: {typeof occ.confidence === "number" && occ.confidence <= 1 ? `${Math.round(occ.confidence * 100)}%` : `${occ.confidence}`}
                                                </span>
                                              )}
                                            </div>
                                          </div>

                                          <div style={{ fontSize: "11.5px", color: "var(--text-dim)" }}>
                                            Detected: {formatSignatureTimestamp(occ.createdAt)}
                                            {occ.target ? ` · Target: ${occ.target}` : ""}
                                          </div>

                                          {(occ.evidenceDescription || occ.explanation) && (
                                            <div style={{ fontSize: "12px", color: "var(--text-sub)", lineHeight: 1.45, wordBreak: "break-word" }}>
                                              <strong>Evidence:</strong> {occ.evidenceDescription || occ.explanation}
                                            </div>
                                          )}

                                          {occ.scanId && (
                                            <div>
                                              <button
                                                type="button"
                                                className="btn btn-ghost signature-open-scan-btn"
                                                onClick={() => handleOpenScan(occ.scanId)}
                                              >
                                                Open Scan Details →
                                              </button>
                                            </div>
                                          )}
                                        </li>
                                      ))}
                                    </ul>
                                  </div>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}

                    {filteredSignatures.unverified.length > 0 && (
                      <div>
                        <div style={{ fontSize: "11px", fontWeight: "700", color: "#fbbf24", marginBottom: "4px", textTransform: "uppercase", letterSpacing: "0.04em" }}>
                          Unverified / Incomplete Evidence ({filteredSignatures.unverified.length})
                        </div>
                        <p style={{ fontSize: "11.5px", color: "var(--text-dim)", margin: "0 0 8px 0" }}>
                          Not confirmed as threat detections. Expand to inspect why verification was incomplete and which fields were unavailable.
                        </p>
                        <ul className="signature-list">
                          {filteredSignatures.unverified.map((sig) => {
                            const key = `${sig.kind}::${sig.id}`;
                            const isExpanded = expandedSignatureKeys.has(key);
                            const panelId = `sig-panel-unverified-${sig.id.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
                            const unavailableSet = Array.from(
                              new Set(sig.occurrences.flatMap((o) => o.unavailableFields))
                            );
                            return (
                              <li key={key} className={`signature-card unverified ${isExpanded ? "expanded" : ""}`}>
                                <button
                                  type="button"
                                  className="signature-toggle"
                                  aria-expanded={isExpanded}
                                  aria-controls={panelId}
                                  onClick={() => toggleSignatureExpanded(key)}
                                >
                                  <span className="signature-toggle-main">
                                    <span
                                      className="detected-flag-chip unverified-chip"
                                      style={{
                                        background: "rgba(245, 158, 11, 0.12)",
                                        borderColor: "rgba(245, 158, 11, 0.35)",
                                        color: "#fde68a",
                                      }}
                                    >
                                      <span>{sig.id}</span>
                                      <span style={{ opacity: 0.85, fontSize: "11px" }}>×{sig.count}</span>
                                    </span>
                                    <span className="signature-summary-meta" style={{ color: "#fbbf24" }}>
                                      Unverified evidence · {sig.scanIds.length} {sig.scanIds.length === 1 ? "scan" : "scans"}
                                    </span>
                                  </span>
                                  <span className="signature-chevron" aria-hidden="true">
                                    {isExpanded ? "▾" : "▸"}
                                  </span>
                                </button>

                                {isExpanded && (
                                  <div id={panelId} role="region" aria-label={`${sig.id} unverified evidence details`} className="signature-details">
                                    <div
                                      style={{
                                        padding: "10px 12px",
                                        borderRadius: "8px",
                                        background: "rgba(245, 158, 11, 0.08)",
                                        border: "1px solid rgba(245, 158, 11, 0.25)",
                                        fontSize: "12px",
                                        color: "#fde68a",
                                        lineHeight: 1.45,
                                      }}
                                    >
                                      <strong>Classification Notice:</strong> This record is unverified/incomplete and is not a confirmed threat detection.
                                      {unavailableSet.length > 0 && (
                                        <div style={{ marginTop: "4px", color: "var(--text-sub)" }}>
                                          <strong>Unavailable information:</strong> {unavailableSet.join(", ")}
                                        </div>
                                      )}
                                    </div>

                                    <ul className="signature-occurrence-list">
                                      {sig.occurrences.map((occ, occIdx) => (
                                        <li key={`${occ.scanId ?? "missing"}-${occIdx}`} className="signature-occurrence-item">
                                          <div className="signature-occurrence-header">
                                            <span style={{ fontWeight: 700, fontSize: "12px", color: "var(--text-main)", wordBreak: "break-all" }}>
                                              {occ.scanId ?? "Scan ID unavailable"}
                                            </span>
                                            {occ.scanType && (
                                              <span className="badge" style={{ background: "rgba(245, 158, 11, 0.14)", color: "#fde68a", border: "1px solid rgba(245, 158, 11, 0.3)" }}>
                                                {occ.scanType}
                                              </span>
                                            )}
                                          </div>
                                          <div style={{ fontSize: "11.5px", color: "var(--text-dim)" }}>
                                            Recorded: {formatSignatureTimestamp(occ.createdAt)}
                                            {occ.target ? ` · Target: ${occ.target}` : ""}
                                          </div>
                                          {occ.unverifiedReason && (
                                            <div style={{ fontSize: "12px", color: "var(--text-sub)", lineHeight: 1.45, wordBreak: "break-word" }}>
                                              <strong>Why unverified:</strong> {occ.unverifiedReason}
                                            </div>
                                          )}
                                          {occ.scanId && (
                                            <div>
                                              <button
                                                type="button"
                                                className="btn btn-ghost signature-open-scan-btn"
                                                onClick={() => handleOpenScan(occ.scanId)}
                                              >
                                                Open Scan Details →
                                              </button>
                                            </div>
                                          )}
                                        </li>
                                      ))}
                                    </ul>
                                  </div>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </div>

          <div style={{ marginTop: "16px", padding: "10px 14px", background: "rgba(6, 182, 212, 0.08)", border: "1px solid rgba(6, 182, 212, 0.2)", borderRadius: "8px" }}>
            <span style={{ fontSize: "12px", color: "var(--text-sub)", display: "block" }}>
              <strong>Interpretation:</strong> A low or empty scan history is not proof that a website, message, or payment is safe.
            </span>
          </div>
        </div>
      </div>

      {/* Recent Incidents Table */}
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px", flexWrap: "wrap", gap: "10px" }}>
          <div>
            <h3 style={{ fontSize: "16px", fontWeight: "700", color: "var(--text-main)", margin: 0 }}>
              Recent Security Interceptions
            </h3>
            <span style={{ fontSize: "12px", color: "var(--text-dim)" }}>Live stream of URL, website, payment, and email audits</span>
          </div>
          <button type="button" className="btn btn-ghost" onClick={() => onNavigateHistory()}>
            View All Incident Logs →
          </button>
        </div>

        {recent.length === 0 ? (
          <div style={{ textAlign: "center", color: "var(--text-dim)", padding: "40px 0", fontSize: "13px" }}>
            No scans recorded yet. Run a Website, Payment, or Email scan (or scan via the extension) to populate real telemetry.
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Vector</th>
                  <th>Target / Domain</th>
                  <th>Risk Score</th>
                  <th>Severity Level</th>
                  <th>Method</th>
                  <th>Recorded At</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {recent.map((s) => (
                  <tr
                    key={s.id}
                    onClick={() => handleOpenScan(s.id)}
                    style={{ cursor: "pointer" }}
                    title="Click to inspect scan details"
                  >
                    <td style={{ fontWeight: "700", textTransform: "uppercase", fontSize: "11px", color: "var(--accent-cyan)" }}>
                      {s.scan_type}
                    </td>
                    <td style={{ maxWidth: "280px", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", color: "var(--text-main)" }}>
                      {s.normalized_domain || s.submitted_content}
                    </td>
                    <td style={{ fontWeight: "800", color: s.risk_score > 60 ? "#f87171" : s.risk_score > 20 ? "#fbbf24" : "#34d399" }}>
                      {s.risk_score} / 100
                    </td>
                    <td>
                      <span className={`badge badge-${s.risk_level}`}>{s.risk_level}</span>
                    </td>
                    <td style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase" }}>
                      {s.detection_method}
                    </td>
                    <td style={{ fontSize: "12px", color: "var(--text-dim)" }}>
                      {new Date(s.created_at).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ padding: "4px 10px", fontSize: "11.5px" }}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleOpenScan(s.id);
                        }}
                      >
                        Details →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Real Engine Telemetry Derived From Recorded Scans */}
      <div className="card" style={{ padding: "20px 24px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px", flexWrap: "wrap", gap: "12px" }}>
          <div>
            <h3 style={{ fontSize: "16px", fontWeight: "700", color: "var(--text-main)", margin: 0 }}>
              🛡️ Detection Engine Telemetry
            </h3>
            <span style={{ fontSize: "12px", color: "var(--text-dim)" }}>
              Production deterministic rules + optional AI assessment; candidate ML models remain in Shadow Mode (`production_active: false`)
            </span>
          </div>
          <button
            type="button"
            className="trend-pill"
            onClick={() => onNavigateShadow?.()}
            style={{ background: "rgba(251, 191, 36, 0.12)", color: "#fbbf24", border: "1px solid rgba(251, 191, 36, 0.25)", cursor: "pointer" }}
          >
            Shadow Mode Only (Candidates Inactive) →
          </button>
        </div>

        <div className="grid-4" style={{ gap: "12px", marginTop: "12px" }}>
          <div style={{ background: "rgba(255, 255, 255, 0.02)", padding: "12px 14px", borderRadius: "8px", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: "11px", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>Rules-Only Scans</div>
            <div style={{ fontSize: "13px", fontWeight: "700", color: "var(--text-main)", marginTop: "4px" }}>{rulesOnlyCount}/{total}</div>
            <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "2px" }}>Deterministic heuristics</div>
          </div>

          <div style={{ background: "rgba(255, 255, 255, 0.02)", padding: "12px 14px", borderRadius: "8px", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: "11px", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>Hybrid / AI Scans</div>
            <div style={{ fontSize: "13px", fontWeight: "700", color: "#38bdf8", marginTop: "4px" }}>{hybridOrAiCount}/{total}</div>
            <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "2px" }}>Rules + Gemini context</div>
          </div>

          <div style={{ background: "rgba(255, 255, 255, 0.02)", padding: "12px 14px", borderRadius: "8px", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: "11px", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>Production Gate Status</div>
            <div style={{ fontSize: "13px", fontWeight: "700", color: "#fbbf24", marginTop: "4px" }}>Gate Locked (Shadow Mode)</div>
            <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "2px" }}>Requires independent verification</div>
          </div>

          <div style={{ background: "rgba(255, 255, 255, 0.02)", padding: "12px 14px", borderRadius: "8px", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: "11px", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>Safety Invariants</div>
            <div style={{ fontSize: "13px", fontWeight: "700", color: "var(--text-main)", marginTop: "4px" }}>Severity Floor Enforced</div>
            <div style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "2px" }}>AI/ML cannot downgrade rules</div>
          </div>
        </div>
      </div>
    </div>
  );
};
