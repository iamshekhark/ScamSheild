import React, { useState, useEffect } from "react";
import { supabase } from "../lib/supabase";
import type { NotificationPreferences, NotificationDeliveryLog } from "../lib/supabase";
import {
  describeDeliveryErrorCode,
  formatDeliveryTimestamp,
  summarizeDeliveryFailures
} from "../lib/notificationDelivery";

interface NotificationSettingsProps {
  userId: string;
}

export const NotificationSettings: React.FC<NotificationSettingsProps> = ({ userId }) => {
  const [prefs, setPrefs] = useState<NotificationPreferences>({
    user_id: userId,
    recipient_email: "",
    recipient_verified: false,
    suspicious_email_alerts: true,
    critical_risk_alerts: true,
    account_security_alerts: true,
    connection_status_alerts: true,
    weekly_summary: true,
    updated_at: new Date().toISOString()
  });

  const [logs, setLogs] = useState<NotificationDeliveryLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState("");
  const [actionError, setActionError] = useState("");
  const [testingAlert, setTestingAlert] = useState(false);
  const [logSearch, setLogSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null);

  useEffect(() => {
    loadSettings();
  }, [userId]);

  const loadSettings = async () => {
    setLoading(true);
    try {
      // 1. Load preferences
      const { data: prefData } = await supabase
        .from("notification_preferences")
        .select("*")
        .eq("user_id", userId)
        .maybeSingle();

      if (prefData) setPrefs(prefData as NotificationPreferences);

      // 2. Load delivery logs
      const { data: logData } = await supabase
        .from("notification_delivery_log")
        .select("*")
        .eq("user_id", userId)
        .order("created_at", { ascending: false });

      if (logData) setLogs(logData as NotificationDeliveryLog[]);
    } catch (err) {
      console.warn("Failed to load notification settings:", err);
    } finally {
      setLoading(false);
    }
  };

  const handleToggle = (key: keyof NotificationPreferences) => {
    setPrefs((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleSave = async () => {
    setSaving(true);
    setSaveMessage("");
    setActionError("");
    try {
      const { error } = await supabase
        .from("notification_preferences")
        .upsert({ ...prefs, updated_at: new Date().toISOString() });

      if (error) throw error;
      setSaveMessage("Notification preferences saved successfully.");
      setTimeout(() => setSaveMessage(""), 3000);
    } catch (err: unknown) {
      setActionError("Failed to save preferences: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setSaving(false);
    }
  };

  const handleSendTestAlert = async () => {
    setTestingAlert(true);
    setActionError("");
    setSaveMessage("");
    try {
      const res = await supabase.functions.invoke("process-email-notification", {
        body: {
          userId,
          notificationType: "high_risk_alert",
          payload: {
            sender: "Paytm Security <alert-support@paytrn-security.xyz>",
            subject: "[TEST ALERT] Suspicious Phishing Attempt Filtered",
            riskScore: 95,
            riskLevel: "critical",
            explanation: "This is a verified test alert dispatched from your ScamShield protection suite.",
            indicators: [{ description: "Simulated credential harvesting threat vector" }],
            recommendations: ["No action required. Your email notification pipeline is operational."],
            detectedAt: new Date().toUTCString(),
            fingerprint: "test_alert_" + Date.now()
          }
        }
      });

      await loadSettings();

      const body = (res.data || {}) as {
        success?: boolean;
        deliveryStatus?: string;
        errorCode?: string | null;
        error?: string | null;
        failedBeforeDispatch?: boolean;
      };

      if (res.error) {
        const desc = body.errorCode ? describeDeliveryErrorCode(body.errorCode) : null;
        setActionError(
          desc
            ? `Test alert not delivered (${desc.code}): ${desc.explanation}`
            : `Test alert failed: ${res.error.message || "Notification dispatch failed."}`
        );
        return;
      }

      if (body.success === false || body.deliveryStatus === "failed") {
        const desc = describeDeliveryErrorCode(body.errorCode || body.error);
        setActionError(`Test alert not delivered (${desc.code}): ${desc.explanation}`);
        return;
      }

      setSaveMessage(`Test alert accepted for ${prefs.recipient_email || "your account"}. Check delivery status below.`);
    } catch (err: unknown) {
      setActionError("Test alert failed: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setTestingAlert(false);
    }
  };

  const handleSendWeeklySummary = async () => {
    setActionError("");
    setSaveMessage("");
    try {
      const res = await supabase.functions.invoke("send-weekly-security-summary", {
        body: { userId }
      });
      if (res.error) throw res.error;
      await loadSettings();
      setSaveMessage("Weekly security summary generated and recorded in delivery log.");
    } catch (err: unknown) {
      setActionError("Weekly summary failed: " + (err instanceof Error ? err.message : String(err)));
    }
  };

  const logTypes = Array.from(new Set(logs.map((l) => l.notification_type).filter(Boolean)));
  const deliveredCount = logs.filter((l) => l.delivery_status === "delivered").length;
  const acceptedCount = logs.filter((l) => l.delivery_status === "pending").length;
  const failedCount = logs.filter((l) => l.delivery_status === "failed").length;
  const failureSummary = summarizeDeliveryFailures(logs);
  const filteredLogs = logs.filter((log) => {
    const q = logSearch.trim().toLowerCase();
    const matchesSearch =
      !q ||
      log.notification_type.toLowerCase().includes(q) ||
      log.deduplication_key.toLowerCase().includes(q) ||
      log.delivery_status.toLowerCase().includes(q);
    const matchesStatus =
      statusFilter === "all" ||
      (statusFilter === "delivered"
        ? log.delivery_status === "delivered"
        : statusFilter === "pending"
        ? log.delivery_status === "pending"
        : log.delivery_status === "failed");
    const matchesType = typeFilter === "all" || log.notification_type === typeFilter;
    return matchesSearch && matchesStatus && matchesType;
  });
  const hasLogFilters = logSearch.trim().length > 0 || statusFilter !== "all" || typeFilter !== "all";

  return (
    <div className="space-y-6">
      {/* Alert Recipient Card */}
      <div className="card">
        <h2 style={{ fontSize: 18, fontWeight: 800, marginBottom: 8 }}>Email Alert Preferences</h2>
        <p style={{ color: "var(--text-dim)", fontSize: 13, marginBottom: 16 }}>
          Choose which cybersecurity alerts you want delivered directly to your verified inbox.
        </p>

        <div style={{ display: "flex", alignItems: "center", gap: 12, padding: "14px 16px", background: "var(--bg-surface)", borderRadius: 8, border: "1px solid var(--border-subtle)", marginBottom: 20 }}>
          <span style={{ fontSize: 24 }}>📬</span>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-dim)", textTransform: "uppercase" }}>Notification Recipient</div>
            <div style={{ fontSize: 15, fontWeight: 800, color: "var(--text-pure)" }}>{prefs.recipient_email || "No recipient configured"}</div>
          </div>
          <span className={`badge ${prefs.recipient_verified ? "badge-safe" : "badge-critical"}`}>
            {prefs.recipient_verified ? "✓ Verified Recipient" : "⚠️ Needs Verification"}
          </span>
        </div>

        {/* Toggle Options */}
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: 14 }}>🚨 Critical Phishing Threats</div>
              <div style={{ fontSize: 12, color: "#64748B" }}>Immediate email notifications for severe credential theft and brand spoofing</div>
            </div>
            <input
              type="checkbox"
              style={{ width: 18, height: 18, cursor: "pointer" }}
              checked={prefs.critical_risk_alerts}
              onChange={() => handleToggle("critical_risk_alerts")}
            />
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: 14 }}>⚠️ Suspicious Email Alerts</div>
              <div style={{ fontSize: 12, color: "#64748B" }}>Notifications when incoming emails contain risky links or invoice requests</div>
            </div>
            <input
              type="checkbox"
              style={{ width: 18, height: 18, cursor: "pointer" }}
              checked={prefs.suspicious_email_alerts}
              onChange={() => handleToggle("suspicious_email_alerts")}
            />
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: 14 }}>🔐 Account Security Alerts</div>
              <div style={{ fontSize: 12, color: "#64748B" }}>Alerts for new sign-ins from unrecognized devices or IP addresses</div>
            </div>
            <input
              type="checkbox"
              style={{ width: 18, height: 18, cursor: "pointer" }}
              checked={prefs.account_security_alerts}
              onChange={() => handleToggle("account_security_alerts")}
            />
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: 14 }}>🔄 Mailbox Connection Status</div>
              <div style={{ fontSize: 12, color: "#64748B" }}>Notice when a Gmail or Outlook OAuth session expires or is revoked</div>
            </div>
            <input
              type="checkbox"
              style={{ width: 18, height: 18, cursor: "pointer" }}
              checked={prefs.connection_status_alerts}
              onChange={() => handleToggle("connection_status_alerts")}
            />
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: 14 }}>📊 Weekly Cyber Defense Digest</div>
              <div style={{ fontSize: 12, color: "#64748B" }}>Every Monday morning summary of blocked threats and scam analytics</div>
            </div>
            <input
              type="checkbox"
              style={{ width: 18, height: 18, cursor: "pointer" }}
              checked={prefs.weekly_summary}
              onChange={() => handleToggle("weekly_summary")}
            />
          </div>
        </div>

        <div style={{ display: "flex", gap: 12, marginTop: 24, alignItems: "center", flexWrap: "wrap" }}>
          <button type="button" className="btn btn-primary" onClick={handleSave} disabled={saving}>
            {saving ? "Saving…" : "Save Notification Preferences"}
          </button>
          <button type="button" className="btn btn-ghost" onClick={handleSendTestAlert} disabled={testingAlert}>
            {testingAlert ? "Sending Test…" : "🚀 Send Test Alert"}
          </button>
          <button type="button" className="btn btn-ghost" onClick={handleSendWeeklySummary}>
            📊 Trigger Weekly Summary
          </button>
        </div>
        {saveMessage && (
          <div style={{ marginTop: 12, padding: "8px 12px", borderRadius: 8, background: "rgba(16, 185, 129, 0.12)", border: "1px solid rgba(16, 185, 129, 0.3)", color: "#6ee7b7", fontSize: 12.5, fontWeight: 600 }}>
            {saveMessage}
          </div>
        )}
        {actionError && (
          <div style={{ marginTop: 12, padding: "8px 12px", borderRadius: 8, background: "rgba(239, 68, 68, 0.12)", border: "1px solid rgba(239, 68, 68, 0.3)", color: "#fca5a5", fontSize: 12.5, fontWeight: 600 }}>
            {actionError}
          </div>
        )}
      </div>

      {/* Delivery Logs Table */}
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
          <div>
            <h3 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>Notification Delivery Log ({logs.length})</h3>
            <span style={{ fontSize: 12, color: "var(--text-dim)" }}>
              {deliveredCount} delivered{acceptedCount > 0 ? ` · ${acceptedCount} accepted` : ""} · {failedCount} failed
            </span>
          </div>
          <button type="button" className="btn btn-ghost" onClick={loadSettings} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh Log"}
          </button>
        </div>

        {failedCount > 0 && (
          <div style={{ marginBottom: 14, padding: "10px 14px", borderRadius: 8, background: "rgba(245, 158, 11, 0.08)", border: "1px solid rgba(245, 158, 11, 0.28)", fontSize: 12.5, color: "#fde68a", lineHeight: 1.45 }}>
            <strong>{failureSummary.headline}</strong> {failureSummary.detail}
          </div>
        )}

        {logs.length > 0 && (
          <div className="signature-controls" style={{ marginBottom: 14 }}>
            <input
              type="search"
              className="input-field signature-search-input"
              aria-label="Search notification delivery log"
              placeholder="Search by type or deduplication key…"
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
            />
            <select
              className="input-field signature-filter-select"
              aria-label="Filter delivery log by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="all">All Statuses ({logs.length})</option>
              <option value="delivered">Delivered ({deliveredCount})</option>
              <option value="pending">Provider Accepted ({acceptedCount})</option>
              <option value="failed">Failed ({failedCount})</option>
            </select>
            <select
              className="input-field signature-filter-select"
              aria-label="Filter delivery log by notification type"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
            >
              <option value="all">All Types ({logTypes.length})</option>
              {logTypes.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
            {hasLogFilters && (
              <button
                type="button"
                className="btn btn-ghost signature-clear-btn"
                onClick={() => {
                  setLogSearch("");
                  setStatusFilter("all");
                  setTypeFilter("all");
                }}
              >
                Clear Filters
              </button>
            )}
          </div>
        )}

        {loading ? (
          <p style={{ color: "#64748B", fontSize: 13 }}>Loading delivery log…</p>
        ) : logs.length === 0 ? (
          <p style={{ color: "#64748B", fontSize: 13 }}>No alerts dispatched yet.</p>
        ) : filteredLogs.length === 0 ? (
          <p style={{ color: "#64748B", fontSize: 13 }}>No delivery log entries match the active filters.</p>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Deduplication Key</th>
                  <th>Delivery Status</th>
                  <th>Attempts</th>
                  <th>Failure Reason</th>
                  <th>Dispatched At</th>
                </tr>
              </thead>
              <tbody>
                {filteredLogs.map((log) => {
                  const isExpanded = expandedLogId === log.id;
                  const errDesc = log.delivery_status === "failed" ? describeDeliveryErrorCode(log.last_error_code) : null;
                  const ts = formatDeliveryTimestamp(log);
                  const statusBadgeClass =
                    log.delivery_status === "delivered"
                      ? "badge-safe"
                      : log.delivery_status === "pending"
                      ? "badge-warning"
                      : "badge-critical";
                  const statusLabel =
                    log.delivery_status === "pending" ? "PROVIDER ACCEPTED" : log.delivery_status.toUpperCase();
                  return (
                    <React.Fragment key={log.id}>
                      <tr
                        onClick={() => setExpandedLogId(isExpanded ? null : log.id)}
                        style={{ cursor: "pointer" }}
                        title="Click to inspect delivery details"
                      >
                        <td style={{ fontWeight: 700 }}>{log.notification_type}</td>
                        <td style={{ fontFamily: "monospace", fontSize: 11.5, color: "#64748B", maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {log.deduplication_key}
                        </td>
                        <td>
                          <span className={`badge ${statusBadgeClass}`}>
                            {statusLabel}
                          </span>
                        </td>
                        <td>{log.attempt_count}</td>
                        <td style={{ fontSize: 12, color: errDesc ? "#fca5a5" : "#64748B" }}>
                          {errDesc ? errDesc.code : "—"}
                        </td>
                        <td style={{ fontSize: 12, color: "#64748B" }}>
                          {ts.formatted}
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr>
                          <td colSpan={6} style={{ background: "rgba(15, 23, 42, 0.45)", padding: "10px 14px", fontSize: 12 }}>
                            <div><strong>Log ID:</strong> {log.id}</div>
                            <div style={{ wordBreak: "break-all", marginTop: 4 }}><strong>Full Deduplication Key:</strong> {log.deduplication_key}</div>
                            <div style={{ marginTop: 4 }}>
                              <strong>Status:</strong> {log.delivery_status} · <strong>Attempts:</strong> {log.attempt_count} · <strong>{ts.label}:</strong> {ts.formatted}
                            </div>
                            {log.provider_message_id && (
                              <div style={{ marginTop: 4 }}><strong>Provider Message ID:</strong> <code>{log.provider_message_id}</code></div>
                            )}
                            {errDesc && (
                              <div style={{ marginTop: 6, color: "#fca5a5" }}>
                                <strong>Failure Reason ({errDesc.code}):</strong> {errDesc.explanation}
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
