import React, { useState, useEffect, useCallback } from "react";
import { invokeEdgeFunction, isLiveSupabaseConfigured } from "../lib/supabase";

interface PairedDevice {
  id: string;
  device_name: string;
  token_prefix: string;
  status: "active" | "revoked";
  last_seen_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

interface PrivacySettings {
  website_history_sync_enabled: boolean;
  full_url_sync_enabled: boolean;
  retention_days: number;
}

interface ExtensionConnectProps {
  userId: string;
  onNavigateActivity?: () => void;
}

export const ExtensionConnect: React.FC<ExtensionConnectProps> = ({ onNavigateActivity }) => {
  const [settings, setSettings] = useState<PrivacySettings>({
    website_history_sync_enabled: false,
    full_url_sync_enabled: false,
    retention_days: 30,
  });
  const [devices, setDevices] = useState<PairedDevice[]>([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [pairingCode, setPairingCode] = useState<string | null>(null);
  const [pairingExpiresAt, setPairingExpiresAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const loadOverview = useCallback(async () => {
    if (!isLiveSupabaseConfigured) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setMessage(null);
    const { data, error } = await invokeEdgeFunction("extension-sync", { action: "get_sync_overview" });
    if (error) {
      setMessage({ type: "err", text: `[${error.code}] ${error.message}` });
      setLoading(false);
      return;
    }
    if (data?.settings) {
      setSettings({
        website_history_sync_enabled: Boolean(data.settings.website_history_sync_enabled),
        full_url_sync_enabled: Boolean(data.settings.full_url_sync_enabled),
        retention_days: Number(data.settings.retention_days || 30),
      });
    }
    setDevices(Array.isArray(data?.devices) ? data.devices : []);
    setTotalEvents(Number(data?.total_events || 0));
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const updatePrivacy = async (patch: Partial<PrivacySettings>) => {
    setBusy(true);
    setMessage(null);
    const next = { ...settings, ...patch };
    const { data, error } = await invokeEdgeFunction("extension-sync", {
      action: "update_privacy_settings",
      ...next,
    });
    if (error || !data?.ok) {
      setMessage({
        type: "err",
        text: error ? `[${error.code}] ${error.message}` : "Failed to update privacy settings.",
      });
    } else {
      setSettings(next);
      setMessage({ type: "ok", text: "Privacy preferences saved." });
    }
    setBusy(false);
  };

  const handleGenerateCode = async () => {
    setBusy(true);
    setMessage(null);
    const { data, error } = await invokeEdgeFunction("extension-sync", {
      action: "create_pairing_code",
    });
    if (error || !data?.ok) {
      setMessage({
        type: "err",
        text: error ? `[${error.code}] ${error.message}` : "Could not generate pairing code.",
      });
    } else {
      setPairingCode(data.pairing_code);
      setPairingExpiresAt(data.expires_at);
    }
    setBusy(false);
  };

  const handleRevokeDevice = async (deviceId: string) => {
    setBusy(true);
    setMessage(null);
    const { data, error } = await invokeEdgeFunction("extension-sync", {
      action: "revoke_device",
      device_id: deviceId,
    });
    if (error || !data?.ok) {
      setMessage({
        type: "err",
        text: error ? `[${error.code}] ${error.message}` : "Revoke failed.",
      });
    } else {
      setDevices((prev) => prev.map((d) => (d.id === deviceId ? { ...d, status: "revoked", revoked_at: new Date().toISOString() } : d)));
      setMessage({ type: "ok", text: "Device revoked. Future sync requests from that token will be rejected." });
    }
    setBusy(false);
  };

  const handleDeleteAllHistory = async () => {
    if (!window.confirm("Delete all synced website visit history from your ScamShield cloud account?")) return;
    setBusy(true);
    setMessage(null);
    const { data, error } = await invokeEdgeFunction("extension-sync", {
      action: "delete_history",
    });
    if (error || !data?.ok) {
      setMessage({
        type: "err",
        text: error ? `[${error.code}] ${error.message}` : "Delete failed.",
      });
    } else {
      setTotalEvents(0);
      setMessage({ type: "ok", text: "All synced website visit history has been deleted." });
    }
    setBusy(false);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <div className="card" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ fontSize: "18px", fontWeight: 700, margin: 0 }}>Extension Connection & Privacy Controls</h2>
          <p style={{ color: "var(--text-muted)", fontSize: "13px", margin: "4px 0 0 0" }}>
            Pair your Chrome extension with a short-lived code. Browsing sync is strictly opt-in and excludes incognito tabs, passwords, cookies, and form fields.
          </p>
        </div>
        {onNavigateActivity && (
          <button type="button" className="btn btn-secondary" onClick={onNavigateActivity}>
            View Extension Activity ({totalEvents})
          </button>
        )}
      </div>

      {message && (
        <div
          className="card"
          style={{
            borderColor: message.type === "err" ? "#ef4444" : "#10b981",
            color: message.type === "err" ? "#fca5a5" : "#6ee7b7",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: "12px",
          }}
        >
          <span>{message.text}</span>
          {message.type === "err" && (
            <button type="button" className="btn btn-secondary" onClick={loadOverview} disabled={loading}>
              Retry
            </button>
          )}
        </div>
      )}

      {/* Privacy Controls */}
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
        <h3 style={{ margin: 0, fontSize: "15px", fontWeight: 700 }}>Privacy & Retention Controls</h3>
        <label style={{ display: "flex", alignItems: "center", gap: "10px", cursor: "pointer", fontSize: "13px" }}>
          <input
            type="checkbox"
            checked={settings.website_history_sync_enabled}
            disabled={busy || loading}
            onChange={(e) => updatePrivacy({ website_history_sync_enabled: e.target.checked })}
          />
          <span>
            <strong>Enable Opt-In Website History Sync</strong> — Allow paired extensions to sync visited domain risk summaries.
          </span>
        </label>

        <label style={{ display: "flex", alignItems: "center", gap: "10px", cursor: "pointer", fontSize: "13px" }}>
          <input
            type="checkbox"
            checked={settings.full_url_sync_enabled}
            disabled={busy || loading}
            onChange={(e) => updatePrivacy({ full_url_sync_enabled: e.target.checked })}
          />
          <span>
            <strong>Include Normalized URL Path & Page Title</strong> (Query strings, hashes, and credentials are always stripped).
          </span>
        </label>

        <div style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
          <label htmlFor="retention-select" style={{ fontSize: "13px", fontWeight: 600 }}>Retention Window:</label>
          <select
            id="retention-select"
            className="input-field"
            style={{ width: "160px", margin: 0 }}
            value={settings.retention_days}
            disabled={busy || loading}
            onChange={(e) => updatePrivacy({ retention_days: Number(e.target.value) })}
          >
            <option value={7}>7 days</option>
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
            <option value={365}>365 days</option>
          </select>

          <button
            type="button"
            className="btn btn-secondary"
            style={{ marginLeft: "auto", borderColor: "rgba(239, 68, 68, 0.45)", color: "#fca5a5" }}
            disabled={busy || totalEvents === 0}
            onClick={handleDeleteAllHistory}
          >
            Delete All Synced History ({totalEvents})
          </button>
        </div>
      </div>

      {/* Pairing Code Generator */}
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
          <div>
            <h3 style={{ margin: 0, fontSize: "15px", fontWeight: 700 }}>Pair a Chrome Extension</h3>
            <p style={{ margin: "4px 0 0 0", fontSize: "12px", color: "var(--text-muted)" }}>
              Generate a single-use 10-minute code and paste it into Extension → Account → Extension Activity Sync.
            </p>
          </div>
          <button type="button" className="btn btn-primary" disabled={busy || loading} onClick={handleGenerateCode}>
            Generate Pairing Code
          </button>
        </div>

        {pairingCode && (
          <div
            style={{
              padding: "14px",
              borderRadius: "8px",
              border: "1px solid rgba(6, 182, 212, 0.4)",
              background: "rgba(6, 182, 212, 0.08)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "10px",
            }}
          >
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase" }}>Single-Use Pairing Code</div>
              <div style={{ fontSize: "22px", fontWeight: 800, letterSpacing: "2px", fontFamily: "monospace" }}>{pairingCode}</div>
              {pairingExpiresAt && (
                <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                  Expires at {new Date(pairingExpiresAt).toLocaleTimeString()}
                </div>
              )}
            </div>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                void navigator.clipboard?.writeText(pairingCode);
                setMessage({ type: "ok", text: "Pairing code copied to clipboard." });
              }}
            >
              Copy Code
            </button>
          </div>
        )}
      </div>

      {/* Paired Devices */}
      <div className="card">
        <h3 style={{ margin: "0 0 12px 0", fontSize: "15px", fontWeight: 700 }}>Paired Devices ({devices.length})</h3>
        {devices.length === 0 ? (
          <p style={{ color: "var(--text-muted)", fontSize: "13px", margin: 0 }}>No extension devices paired yet.</p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-color, #1e293b)", textAlign: "left", color: "var(--text-muted)" }}>
                <th style={{ padding: "8px" }}>Device</th>
                <th style={{ padding: "8px" }}>Token Prefix</th>
                <th style={{ padding: "8px" }}>Status</th>
                <th style={{ padding: "8px" }}>Last Seen</th>
                <th style={{ padding: "8px" }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((dev) => (
                <tr key={dev.id} style={{ borderBottom: "1px solid rgba(148, 163, 184, 0.12)" }}>
                  <td style={{ padding: "8px", fontWeight: 600 }}>{dev.device_name}</td>
                  <td style={{ padding: "8px", fontFamily: "monospace" }}>{dev.token_prefix}…</td>
                  <td style={{ padding: "8px" }}>
                    <span style={{ color: dev.status === "active" ? "#34d399" : "#f87171", fontWeight: 600 }}>
                      {dev.status.toUpperCase()}
                    </span>
                  </td>
                  <td style={{ padding: "8px", color: "var(--text-muted)" }}>
                    {dev.last_seen_at ? new Date(dev.last_seen_at).toLocaleString() : "Never"}
                  </td>
                  <td style={{ padding: "8px" }}>
                    {dev.status === "active" ? (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        style={{ padding: "4px 10px", fontSize: "12px", borderColor: "rgba(239, 68, 68, 0.45)", color: "#fca5a5" }}
                        disabled={busy}
                        onClick={() => handleRevokeDevice(dev.id)}
                      >
                        Revoke
                      </button>
                    ) : (
                      <span style={{ fontSize: "12px", color: "var(--text-muted)" }}>Revoked</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
