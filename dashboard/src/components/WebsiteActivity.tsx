import React, { useState, useEffect, useMemo, useCallback } from "react";
import { invokeEdgeFunction, supabase, isLiveSupabaseConfigured } from "../lib/supabase";

export interface WebsiteVisitEvent {
  id: string;
  user_id: string;
  device_id?: string | null;
  event_id: string;
  domain: string;
  normalized_url?: string | null;
  page_title?: string | null;
  visited_at: string;
  risk_score: number | null;
  risk_category: string;
  detection_reasons?: Array<{ code?: string; title?: string; severity?: string }>;
  scan_status: "completed" | "incomplete" | "failed" | "unavailable" | "not_yet_scanned";
  engine_version?: string;
}

interface WebsiteActivityProps {
  userId: string;
  onNavigateConnect?: () => void;
}

const SCAN_STATUS_LABELS: Record<WebsiteVisitEvent["scan_status"], string> = {
  completed: "Scan completed",
  incomplete: "Scan incomplete",
  failed: "Scan failed",
  unavailable: "Risk unavailable",
  not_yet_scanned: "Not yet scanned",
};

const RISK_COLORS: Record<string, string> = {
  SAFE: "#34d399",
  LOW: "#38bdf8",
  MEDIUM: "#fbbf24",
  HIGH: "#fb923c",
  CRITICAL: "#f87171",
  UNKNOWN: "#94a3b8",
  UNABLE_TO_VERIFY: "#94a3b8",
};

export const WebsiteActivity: React.FC<WebsiteActivityProps> = ({ userId, onNavigateConnect }) => {
  const [events, setEvents] = useState<WebsiteVisitEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [sortBy, setSortBy] = useState<"newest" | "highest_risk" | "domain">("newest");
  const [selectedEvent, setSelectedEvent] = useState<WebsiteVisitEvent | null>(null);

  const loadVisits = useCallback(async () => {
    if (!isLiveSupabaseConfigured) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const { data, error: fetchErr } = await supabase
        .from("website_visit_events")
        .select("*")
        .eq("user_id", userId)
        .order("visited_at", { ascending: false })
        .limit(250);

      if (fetchErr) throw fetchErr;
      setEvents((data || []) as WebsiteVisitEvent[]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load extension activity.");
    } finally {
      setLoading(false);
    }
  }, [userId]);

  useEffect(() => {
    void loadVisits();
  }, [loadVisits]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events
      .filter((ev) => {
        if (q && !ev.domain.toLowerCase().includes(q) && !(ev.page_title || "").toLowerCase().includes(q)) {
          return false;
        }
        if (riskFilter !== "all" && ev.risk_category.toUpperCase() !== riskFilter) {
          return false;
        }
        if (statusFilter !== "all" && ev.scan_status !== statusFilter) {
          return false;
        }
        return true;
      })
      .sort((a, b) => {
        if (sortBy === "highest_risk") {
          return (b.risk_score ?? -1) - (a.risk_score ?? -1);
        }
        if (sortBy === "domain") {
          return a.domain.localeCompare(b.domain);
        }
        return new Date(b.visited_at).getTime() - new Date(a.visited_at).getTime();
      });
  }, [events, search, riskFilter, statusFilter, sortBy]);

  const handleDeleteDomain = async (domain: string) => {
    const { error: delErr } = await invokeEdgeFunction("extension-sync", { action: "delete_history", domain });
    if (delErr) {
      setError(`[${delErr.code}] ${delErr.message}`);
      return;
    }
    setEvents((prev) => prev.filter((e) => e.domain !== domain));
    if (selectedEvent?.domain === domain) setSelectedEvent(null);
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `scamshield-website-activity-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const elevatedCount = events.filter((e) => ["MEDIUM", "HIGH", "CRITICAL"].includes(e.risk_category.toUpperCase())).length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <div className="card" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ fontSize: "18px", fontWeight: 700, margin: 0 }}>Extension Activity Tracker</h2>
          <p style={{ color: "var(--text-muted)", fontSize: "13px", margin: "4px 0 0 0" }}>
            Monitor browser activity, detected risks, and ScamShield protection events ({events.length} total, {elevatedCount} elevated risk).
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          {onNavigateConnect && (
            <button type="button" className="btn btn-secondary" onClick={onNavigateConnect}>
              Manage Extension & Privacy
            </button>
          )}
          <button type="button" className="btn btn-secondary" onClick={handleExportJson} disabled={filtered.length === 0}>
            Export JSON
          </button>
          <button type="button" className="btn btn-primary" onClick={loadVisits} disabled={loading}>
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="card" style={{ display: "flex", gap: "10px", flexWrap: "wrap", alignItems: "center" }}>
        <input
          type="text"
          className="input-field"
          style={{ flex: "1 1 220px", margin: 0 }}
          placeholder="Search domain or page title..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label="Search visited domains"
        />
        <select
          className="input-field"
          style={{ width: "160px", margin: 0 }}
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value)}
          aria-label="Filter by risk category"
        >
          <option value="all">All Risk Levels</option>
          <option value="SAFE">SAFE</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="UNKNOWN">UNKNOWN</option>
        </select>
        <select
          className="input-field"
          style={{ width: "180px", margin: 0 }}
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Filter by scan status"
        >
          <option value="all">All Scan States</option>
          <option value="completed">Scan completed</option>
          <option value="incomplete">Scan incomplete</option>
          <option value="failed">Scan failed</option>
          <option value="unavailable">Risk unavailable</option>
          <option value="not_yet_scanned">Not yet scanned</option>
        </select>
        <select
          className="input-field"
          style={{ width: "160px", margin: 0 }}
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as "newest" | "highest_risk" | "domain")}
          aria-label="Sort extension activity"
        >
          <option value="newest">Newest First</option>
          <option value="highest_risk">Highest Risk</option>
          <option value="domain">Domain (A–Z)</option>
        </select>
      </div>

      {error && (
        <div className="card" style={{ borderColor: "#ef4444", color: "#fca5a5" }}>
          {error}
        </div>
      )}

      {/* Main Table + Detail Split */}
      <div style={{ display: "grid", gridTemplateColumns: selectedEvent ? "1.3fr 1fr" : "1fr", gap: "16px" }}>
        <div className="card" style={{ overflowX: "auto" }}>
          {loading ? (
            <p style={{ color: "var(--text-muted)", padding: "24px 0", textAlign: "center" }}>Loading extension activity...</p>
          ) : filtered.length === 0 ? (
            <div style={{ padding: "32px 16px", textAlign: "center" }}>
              <p style={{ color: "var(--text-muted)", marginBottom: "12px" }}>
                No synced extension activity matches your filters. Extension activity sync is opt-in and disabled by default.
              </p>
              {onNavigateConnect && (
                <button type="button" className="btn btn-primary" onClick={onNavigateConnect}>
                  Connect Extension & Enable Sync
                </button>
              )}
            </div>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border-color, #1e293b)", textAlign: "left", color: "var(--text-muted)" }}>
                  <th style={{ padding: "10px 8px" }}>Domain</th>
                  <th style={{ padding: "10px 8px" }}>Risk</th>
                  <th style={{ padding: "10px 8px" }}>Scan Status</th>
                  <th style={{ padding: "10px 8px" }}>Visited</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ev) => {
                  const cat = ev.risk_category.toUpperCase();
                  const color = RISK_COLORS[cat] || "#94a3b8";
                  const isSelected = selectedEvent?.id === ev.id;
                  return (
                    <tr
                      key={ev.id}
                      onClick={() => setSelectedEvent(ev)}
                      style={{
                        borderBottom: "1px solid rgba(148, 163, 184, 0.12)",
                        cursor: "pointer",
                        background: isSelected ? "rgba(6, 182, 212, 0.08)" : "transparent",
                      }}
                    >
                      <td style={{ padding: "10px 8px", fontWeight: 600 }}>
                        <div>{ev.domain}</div>
                        {ev.page_title && (
                          <div style={{ fontSize: "11px", color: "var(--text-muted)", fontWeight: 400 }}>{ev.page_title}</div>
                        )}
                      </td>
                      <td style={{ padding: "10px 8px" }}>
                        <span style={{ color, fontWeight: 700 }}>
                          {cat} {ev.risk_score !== null ? `(${ev.risk_score}/100)` : ""}
                        </span>
                      </td>
                      <td style={{ padding: "10px 8px", color: "var(--text-muted)" }}>
                        {SCAN_STATUS_LABELS[ev.scan_status] || ev.scan_status}
                      </td>
                      <td style={{ padding: "10px 8px", color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                        {new Date(ev.visited_at).toLocaleString()}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {selectedEvent && (
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: "12px", alignSelf: "start" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <h3 style={{ margin: 0, fontSize: "16px", fontWeight: 700 }}>{selectedEvent.domain}</h3>
              <button type="button" className="btn btn-ghost" onClick={() => setSelectedEvent(null)}>✕</button>
            </div>
            <div style={{ fontSize: "13px", color: "var(--text-muted)" }}>
              <div><strong>Status:</strong> {SCAN_STATUS_LABELS[selectedEvent.scan_status] || selectedEvent.scan_status}</div>
              <div><strong>Risk Score:</strong> {selectedEvent.risk_score !== null ? `${selectedEvent.risk_score}/100` : "Unavailable"} ({selectedEvent.risk_category})</div>
              <div><strong>Visited:</strong> {new Date(selectedEvent.visited_at).toLocaleString()}</div>
              {selectedEvent.normalized_url && (
                <div style={{ wordBreak: "break-all" }}><strong>Path:</strong> {selectedEvent.normalized_url}</div>
              )}
              <div><strong>Engine Version:</strong> {selectedEvent.engine_version || "8.3"}</div>
            </div>

            <div>
              <strong style={{ fontSize: "13px" }}>Detection Reasons</strong>
              {selectedEvent.detection_reasons && selectedEvent.detection_reasons.length > 0 ? (
                <ul style={{ margin: "6px 0 0 16px", padding: 0, fontSize: "12px", color: "var(--text-muted)" }}>
                  {selectedEvent.detection_reasons.map((r, idx) => (
                    <li key={idx} style={{ marginBottom: "4px" }}>
                      <strong>[{r.severity || "LOW"}]</strong> {r.title || r.code}
                    </li>
                  ))}
                </ul>
              ) : (
                <p style={{ fontSize: "12px", color: "var(--text-muted)", margin: "6px 0 0 0" }}>
                  No threat indicators recorded for this visit.
                </p>
              )}
            </div>

            <button
              type="button"
              className="btn btn-secondary"
              style={{ borderColor: "rgba(239, 68, 68, 0.45)", color: "#fca5a5" }}
              onClick={() => handleDeleteDomain(selectedEvent.domain)}
            >
              Delete All Visits for {selectedEvent.domain}
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
