import React, { useMemo, useState } from "react";
import type { ScanRecord } from "../lib/supabase";

interface RiskAnalyticsProps {
  scans: ScanRecord[];
  onOpenScanDetails?: (scanId: string) => void;
}

export const RiskAnalytics: React.FC<RiskAnalyticsProps> = ({ scans, onOpenScanDetails }) => {
  const [filterType, setFilterType] = useState<string>("all");
  const [selectedSeverity, setSelectedSeverity] = useState<string | null>(null);
  const [selectedIndicator, setSelectedIndicator] = useState<string | null>(null);

  const filtered = useMemo(
    () => scans.filter((s) => filterType === "all" || s.scan_type === filterType),
    [scans, filterType]
  );

  const counts = useMemo(
    () => ({
      low: filtered.filter((s) => s.risk_level === "low").length,
      medium: filtered.filter((s) => s.risk_level === "medium").length,
      high: filtered.filter((s) => s.risk_level === "high").length,
      critical: filtered.filter((s) => s.risk_level === "critical").length,
    }),
    [filtered]
  );

  const maxRisk = Math.max(1, counts.low, counts.medium, counts.high, counts.critical);

  const categories = useMemo(() => {
    const categoryMap: Record<string, number> = {};
    filtered.forEach((s) => {
      s.indicators?.forEach((ind) => {
        const type = ind.indicator_type || "UNKNOWN";
        categoryMap[type] = (categoryMap[type] || 0) + 1;
      });
    });
    return Object.entries(categoryMap).sort((a, b) => b[1] - a[1]);
  }, [filtered]);

  const maxCat = Math.max(1, ...categories.map((c) => c[1]));

  const drilldownScans = useMemo(() => {
    if (!selectedSeverity && !selectedIndicator) return [];
    return filtered.filter((s) => {
      const matchesSeverity = !selectedSeverity || s.risk_level === selectedSeverity;
      const matchesIndicator =
        !selectedIndicator ||
        (s.indicators || []).some((ind) => (ind.indicator_type || "UNKNOWN") === selectedIndicator);
      return matchesSeverity && matchesIndicator;
    });
  }, [filtered, selectedSeverity, selectedIndicator]);

  const clearSelection = () => {
    setSelectedSeverity(null);
    setSelectedIndicator(null);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div className="filter-row" style={{ alignItems: "center" }}>
        <label htmlFor="risk-analytics-type-filter" style={{ fontSize: 13, fontWeight: 700, color: "var(--text-sub)" }}>
          Filter by Input Type:
        </label>
        <select
          id="risk-analytics-type-filter"
          value={filterType}
          onChange={(e) => setFilterType(e.target.value)}
          className="input-field"
        >
          <option value="all">All Scan Types ({scans.length})</option>
          <option value="url">URLs</option>
          <option value="text">Text / SMS</option>
          <option value="email">Emails</option>
          <option value="message">Messages</option>
          <option value="screenshot">Screenshots</option>
        </select>
        {(selectedSeverity || selectedIndicator) && (
          <button type="button" className="btn btn-ghost" onClick={clearSelection}>
            Clear Selection
          </button>
        )}
      </div>

      <div className="grid-2">
        {/* Interactive Risk Distribution Chart */}
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16, flexWrap: "wrap", gap: 8 }}>
            <h2 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>Risk Severity Distribution</h2>
            <span style={{ fontSize: 11.5, color: "var(--text-dim)" }}>Click a bar to filter scans</span>
          </div>
          <div className="chart-bar-container">
            {[
              { key: "low", label: "Low (0-24)", count: counts.low, color: "#22C55E" },
              { key: "medium", label: "Med (25-49)", count: counts.medium, color: "#F59E0B" },
              { key: "high", label: "High (50-74)", count: counts.high, color: "#EA580C" },
              { key: "critical", label: "Crit (75-100)", count: counts.critical, color: "#EF4444" },
            ].map((bar) => {
              const isSelected = selectedSeverity === bar.key;
              return (
                <button
                  key={bar.key}
                  type="button"
                  className={`chart-bar-col analytics-bar-btn ${isSelected ? "selected" : ""}`}
                  aria-pressed={isSelected}
                  onClick={() => setSelectedSeverity(isSelected ? null : bar.key)}
                >
                  <span className="chart-bar-count">{bar.count}</span>
                  <div
                    className="chart-bar-rect"
                    style={{
                      height: `${Math.max(4, (bar.count / maxRisk) * 100)}%`,
                      background: bar.color,
                    }}
                  />
                  <span className="chart-bar-label">{bar.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Interactive Top Scam Categories */}
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16, flexWrap: "wrap", gap: 8 }}>
            <h2 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>Top Triggered Scam Indicators</h2>
            <span style={{ fontSize: 11.5, color: "var(--text-dim)" }}>Click an indicator to inspect</span>
          </div>
          {categories.length === 0 ? (
            <p style={{ textAlign: "center", color: "var(--text-dim)", padding: "40px 0" }}>
              No threat indicators detected yet in filtered scans.
            </p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {categories.slice(0, 6).map(([cat, count]) => {
                const isSelected = selectedIndicator === cat;
                const isUnverified = cat === "UNVERIFIED_EVIDENCE_SOURCE" || cat.startsWith("UNVERIFIED_");
                return (
                  <button
                    key={cat}
                    type="button"
                    className={`analytics-indicator-btn ${isSelected ? "selected" : ""}`}
                    aria-pressed={isSelected}
                    onClick={() => setSelectedIndicator(isSelected ? null : cat)}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, fontWeight: 700, marginBottom: 5, gap: 8 }}>
                      <span style={{ textAlign: "left", wordBreak: "break-word" }}>
                        {cat.replace(/_/g, " ")}
                        {isUnverified && (
                          <span style={{ marginLeft: 6, fontSize: 10.5, color: "#fbbf24" }}>(Unverified)</span>
                        )}
                      </span>
                      <span style={{ color: "var(--text-dim)", whiteSpace: "nowrap" }}>
                        {count} {count === 1 ? "time" : "times"}
                      </span>
                    </div>
                    <div style={{ height: 8, background: "rgba(148, 163, 184, 0.2)", borderRadius: 4, overflow: "hidden" }}>
                      <div
                        style={{
                          height: "100%",
                          width: `${(count / maxCat) * 100}%`,
                          background: isUnverified ? "#f59e0b" : "#38bdf8",
                          borderRadius: 4,
                        }}
                      />
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Interactive Drill-Down Panel */}
      {(selectedSeverity || selectedIndicator) && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 12 }}>
            <div>
              <h3 style={{ fontSize: 15, fontWeight: 800, margin: 0 }}>
                Matching Scans ({drilldownScans.length})
              </h3>
              <span style={{ fontSize: 12, color: "var(--text-dim)" }}>
                {selectedSeverity ? `Severity: ${selectedSeverity.toUpperCase()}` : ""}
                {selectedSeverity && selectedIndicator ? " · " : ""}
                {selectedIndicator ? `Indicator: ${selectedIndicator}` : ""}
              </span>
            </div>
            <button type="button" className="btn btn-ghost" onClick={clearSelection}>
              Clear Selection
            </button>
          </div>

          {drilldownScans.length === 0 ? (
            <p style={{ color: "var(--text-dim)", fontSize: 13 }}>No scans match this combination.</p>
          ) : (
            <div style={{ overflowX: "auto" }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Target / Domain</th>
                    <th>Score</th>
                    <th>Severity</th>
                    <th>Recorded At</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {drilldownScans.slice(0, 25).map((s) => (
                    <tr key={s.id}>
                      <td style={{ fontWeight: 700, textTransform: "uppercase", fontSize: 11 }}>{s.scan_type}</td>
                      <td style={{ maxWidth: 260, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                        {s.normalized_domain || s.submitted_content}
                      </td>
                      <td style={{ fontWeight: 800 }}>{s.risk_score} / 100</td>
                      <td>
                        <span className={`badge badge-${s.risk_level}`}>{s.risk_level}</span>
                      </td>
                      <td style={{ fontSize: 12, color: "var(--text-dim)" }}>
                        {new Date(s.created_at).toLocaleString()}
                      </td>
                      <td>
                        {onOpenScanDetails && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: "4px 10px", fontSize: 11.5 }}
                            onClick={() => onOpenScanDetails(s.id)}
                          >
                            Open Scan Details →
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
