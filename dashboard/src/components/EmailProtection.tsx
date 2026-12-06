import React, { useState, useEffect, useRef, useMemo } from "react";
import { supabase, LocalMockClient, isLiveSupabaseConfigured, withTimeout, DATA_TIMEOUT_MS } from "../lib/supabase";
import type { ConnectedEmailAccount, EmailScanBatch, EmailScanResult } from "../lib/supabase";
import { initiateEmailOAuth, extractEdgeFunctionError, sanitizeOAuthDiagnostic } from "../lib/oauthHelper";
import { AiInsightsPanel } from "./AiInsightsPanel";
import { computeEmailDashboardMetrics } from "../utils/emailMetrics";

interface EmailProtectionProps {
  userId: string;
  cachedScans?: EmailScanResult[];
  scansLoaded?: boolean;
  connectedAccounts?: ConnectedEmailAccount[];
  selectedProvider?: "gmail" | "outlook";
  onSelectProvider?: (provider: "gmail" | "outlook") => void;
  onNavigateConnections?: () => void;
  onScansUpdated?: (scans: EmailScanResult[]) => void;
}

const BATCH_SIZE_OPTIONS = [5, 10, 20, 25, 50] as const;
const MAX_BATCHES_PER_RUN = 5;

function getBatchStorageKey(userId: string): string {
  return `scamshield_email_batches_${userId}`;
}

function loadLocalBatches(userId: string): EmailScanBatch[] {
  try {
    const raw = localStorage.getItem(getBatchStorageKey(userId));
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((b: any) => b && b.user_id === userId) : [];
  } catch {
    return [];
  }
}

function saveLocalBatches(userId: string, batches: EmailScanBatch[]) {
  try {
    localStorage.setItem(getBatchStorageKey(userId), JSON.stringify(batches.slice(0, 50)));
  } catch {
    // ignore quota errors
  }
}

export const EmailProtection: React.FC<EmailProtectionProps> = ({
  userId,
  cachedScans,
  scansLoaded = false,
  connectedAccounts = [],
  selectedProvider: controlledProvider,
  onSelectProvider,
  onNavigateConnections,
  onScansUpdated
}) => {
  const [localProvider, setLocalProvider] = useState<"gmail" | "outlook">("gmail");
  const activeProvider = controlledProvider ?? localProvider;
  const setActiveProvider = (p: "gmail" | "outlook") => {
    setLocalProvider(p);
    onSelectProvider?.(p);
    setSelectedBatchId(null);
    setBatchError("");
  };

  const [scans, setScans] = useState<EmailScanResult[]>(cachedScans || []);
  const [loading, setLoading] = useState(!scansLoaded);
  const [loadError, setLoadError] = useState("");
  const [connectingProvider, setConnectingProvider] = useState<"gmail" | "outlook" | null>(null);
  const [connectError, setConnectError] = useState("");

  // Batch scanning state
  const [batchSize, setBatchSize] = useState<number>(10);
  const [batches, setBatches] = useState<EmailScanBatch[]>(() => (userId ? loadLocalBatches(userId) : []));
  const [batchRunning, setBatchRunning] = useState(false);
  const [batchProgressText, setBatchProgressText] = useState("");
  const [batchError, setBatchError] = useState("");
  const [pendingEstimate, setPendingEstimate] = useState<number | null>(null);
  const [selectedBatchId, setSelectedBatchId] = useState<string | null>(null);
  const cancelBatchRef = useRef(false);
  const batchLockRef = useRef(false);

  // Manual Email Scanner Form State
  const [sender, setSender] = useState("");
  const [subject, setSubject] = useState("");
  const [bodyText, setBodyText] = useState("");
  const [scanning, setScanning] = useState(false);
  const [activeResult, setActiveResult] = useState<EmailScanResult | null>(null);

  const scansRef = useRef<EmailScanResult[]>(cachedScans || []);

  const updateScansState = (updater: EmailScanResult[] | ((prev: EmailScanResult[]) => EmailScanResult[])) => {
    const next = typeof updater === "function" ? updater(scansRef.current) : updater;
    scansRef.current = next;
    setScans(next);
    onScansUpdated?.(next);
  };

  useEffect(() => {
    if (cachedScans) {
      scansRef.current = cachedScans;
      setScans(cachedScans);
    }
  }, [cachedScans]);

  useEffect(() => {
    if (userId) {
      setBatches(loadLocalBatches(userId));
    }
  }, [userId]);

  useEffect(() => {
    if (userId && !scansLoaded) {
      loadScans();
    }
  }, [userId, scansLoaded]);

  const gmailAccount = useMemo(
    () => connectedAccounts.find((a) => a.provider === "gmail") || null,
    [connectedAccounts]
  );
  const outlookAccount = useMemo(
    () => connectedAccounts.find((a) => a.provider === "outlook") || null,
    [connectedAccounts]
  );
  const activeAccount = activeProvider === "gmail" ? gmailAccount : outlookAccount;

  const gmailScans = useMemo(
    () => (gmailAccount ? scans.filter((s) => s.connected_account_id === gmailAccount.id) : []),
    [scans, gmailAccount]
  );
  const outlookScans = useMemo(
    () => (outlookAccount ? scans.filter((s) => s.connected_account_id === outlookAccount.id) : []),
    [scans, outlookAccount]
  );
  const providerScans = activeProvider === "gmail" ? gmailScans : outlookScans;

  const providerBatches = useMemo(
    () => batches.filter((b) => b.provider === activeProvider && (!activeAccount || b.connected_account_id === activeAccount.id)),
    [batches, activeProvider, activeAccount]
  );

  const selectedBatch = useMemo(
    () => providerBatches.find((b) => b.id === selectedBatchId) || null,
    [providerBatches, selectedBatchId]
  );

  const selectedBatchEmails = useMemo(() => {
    if (!selectedBatch) return [];
    const idSet = new Set(selectedBatch.message_ids || []);
    return providerScans.filter(
      (s) => s.batch_id === selectedBatch.id || idSet.has(s.provider_message_id)
    );
  }, [selectedBatch, providerScans]);

  const loadScans = async () => {
    if (!scansLoaded) setLoading(true);
    setLoadError("");
    try {
      const { data, error } = await withTimeout<any>(
        supabase
          .from("email_scan_results")
          .select("*")
          .eq("user_id", userId)
          .not("connected_account_id", "is", null)
          .order("created_at", { ascending: false })
          .limit(200),
        DATA_TIMEOUT_MS,
        "Timed out loading synchronized email scans."
      );

      if (error) throw error;

      if (data) {
        const realScans = (data as EmailScanResult[]).filter(
          (s) =>
            Boolean(s.connected_account_id) &&
            s.connected_account_id !== "acc-gmail-01" &&
            s.user_id === userId &&
            s.user_id !== "demo-user" &&
            !String(s.provider_message_id || "").startsWith("manual_msg_") &&
            !["escan-001", "escan-002", "escan-003"].includes(s.id)
        );
        updateScansState(realScans);
      }
    } catch (err) {
      console.warn("Failed to load email scans:", err);
      setLoadError(err instanceof Error ? err.message : "Failed to load synchronized email scans.");
    } finally {
      setLoading(false);
    }
  };

  const persistBatchRecord = async (batch: EmailScanBatch) => {
    setBatches((prev) => {
      const next = [batch, ...prev.filter((b) => b.id !== batch.id)];
      saveLocalBatches(userId, next);
      return next;
    });
    // Best-effort DB persistence when email_scan_batches migration is applied
    try {
      await supabase.from("email_scan_batches").upsert({
        id: batch.id,
        user_id: batch.user_id,
        connected_account_id: batch.connected_account_id,
        provider: batch.provider,
        mailbox_email: batch.mailbox_email,
        batch_number: batch.batch_number,
        batch_size: batch.batch_size,
        total_messages: batch.total_messages,
        processed_count: batch.processed_count,
        success_count: batch.success_count,
        failed_count: batch.failed_count,
        threats_detected: batch.threats_detected,
        status: batch.status,
        error_summary: batch.error_summary || null,
        started_at: batch.started_at,
        completed_at: batch.completed_at || null
      });
    } catch {
      // Migration may not be applied yet; localStorage persistence still preserves batch history
    }
  };

  const handleConnectProvider = async (provider: "gmail" | "outlook") => {
    setConnectError("");
    setConnectingProvider(provider);
    try {
      const redirectUri = `${window.location.origin}/`;
      const result = await initiateEmailOAuth({
        provider,
        redirectUri,
        supabaseClient: supabase,
        localClient: new LocalMockClient(),
        isLiveConfigured: isLiveSupabaseConfigured
      });
      if (!result.configured || !result.authUrl) {
        if (onNavigateConnections) {
          onNavigateConnections();
          return;
        }
        throw new Error(result.error || `${provider.toUpperCase()} OAuth is not configured.`);
      }
      sessionStorage.setItem("oauth_pending_provider", provider);
      if (result.state) sessionStorage.setItem("oauth_pending_state", result.state);
      if (result.codeVerifier) sessionStorage.setItem("oauth_pending_code_verifier", result.codeVerifier);
      sessionStorage.setItem("oauth_pending_redirect_uri", redirectUri);
      window.location.href = result.authUrl;
    } catch (err: unknown) {
      setConnectError(sanitizeOAuthDiagnostic(err));
      setConnectingProvider(null);
    }
  };

  const runBatchScan = async (retryBatch?: EmailScanBatch) => {
    if (!activeAccount || batchLockRef.current) return;
    batchLockRef.current = true;
    cancelBatchRef.current = false;
    setBatchRunning(true);
    setBatchError("");

    let nextPageToken: string | null = null;
    const baseBatchNum = providerBatches.length;
    const targetBatchSize = retryBatch ? retryBatch.batch_size : batchSize;
    const loops = retryBatch ? 1 : MAX_BATCHES_PER_RUN;

    try {
      for (let i = 0; i < loops; i++) {
        if (cancelBatchRef.current) break;

        const batchNum = baseBatchNum + i + 1;
        const batchId =
          typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
            ? crypto.randomUUID()
            : `batch-${Date.now()}-${i}`;
        const startedAt = new Date().toISOString();

        const initialBatch: EmailScanBatch = {
          id: batchId,
          user_id: userId,
          connected_account_id: activeAccount.id,
          provider: activeProvider,
          mailbox_email: activeAccount.email_address,
          batch_number: batchNum,
          batch_size: targetBatchSize,
          total_messages: targetBatchSize,
          processed_count: 0,
          success_count: 0,
          failed_count: 0,
          threats_detected: 0,
          status: "processing",
          started_at: startedAt,
          created_at: startedAt
        };
        await persistBatchRecord(initialBatch);
        setBatchProgressText(`Processing Batch ${batchNum} (${activeProvider.toUpperCase()}, up to ${targetBatchSize} emails)…`);

        try {
          const res: any = await withTimeout<any>(
            supabase.functions.invoke("sync-email-account", {
              body: {
                accountId: activeAccount.id,
                userId,
                maxResults: targetBatchSize,
                pageToken: nextPageToken,
                rescan: Boolean(retryBatch)
              }
            }),
            20000,
            `Batch ${batchNum} timed out.`
          );

          if (res?.error || res?.data?.success === false) {
            const details = res?.error ? await extractEdgeFunctionError(res.error) : null;
            const errMsg = sanitizeOAuthDiagnostic(details?.serverError || res?.error?.message || res?.data?.error || "Batch scan failed.");
            const failedBatch: EmailScanBatch = {
              ...initialBatch,
              status: "failed",
              failed_count: targetBatchSize,
              error_summary: errMsg,
              completed_at: new Date().toISOString()
            };
            await persistBatchRecord(failedBatch);
            setBatchError(errMsg);
            break;
          }

          const data: Record<string, any> = res.data || {};
          const audited = Number(data.messagesAudited ?? 0);
          const skipped = Number(data.skippedDuplicates ?? 0);
          const failedList = Array.isArray(data.failedMessages) ? data.failedMessages : [];
          const threats = Number(data.threatsIdentified ?? 0);
          const msgIds: string[] = Array.isArray(data.messageIds) ? data.messageIds : [];
          if (typeof data.totalPendingEstimate === "number") {
            setPendingEstimate(Math.max(0, data.totalPendingEstimate - (providerScans.length + audited)));
          }

          const completedBatch: EmailScanBatch = {
            ...initialBatch,
            total_messages: audited + skipped + failedList.length,
            processed_count: audited + failedList.length,
            success_count: audited,
            failed_count: failedList.length,
            threats_detected: threats,
            message_ids: msgIds,
            status: failedList.length > 0 ? "completed_with_errors" : "completed",
            error_summary: failedList.length > 0 ? `${failedList.length} message(s) failed to fetch.` : null,
            completed_at: new Date().toISOString()
          };
          await persistBatchRecord(completedBatch);
          setSelectedBatchId(completedBatch.id);

          nextPageToken = data.nextPageToken || null;
          if (!nextPageToken || (audited === 0 && skipped === 0 && failedList.length === 0)) {
            break;
          }
        } catch (err: unknown) {
          const errMsg = sanitizeOAuthDiagnostic(err);
          await persistBatchRecord({
            ...initialBatch,
            status: "failed",
            failed_count: targetBatchSize,
            error_summary: errMsg,
            completed_at: new Date().toISOString()
          });
          setBatchError(errMsg);
          break;
        }
      }

      await loadScans();
    } finally {
      setBatchRunning(false);
      setBatchProgressText("");
      batchLockRef.current = false;
    }
  };

  const handleScanSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sender || !subject) return;

    setScanning(true);
    try {
      const res = await supabase.functions.invoke("scan-email", {
        body: {
          userId,
          sender,
          subject,
          bodyText,
          allowAi: true
        }
      });

      if (res.error) throw res.error;
      const scanResult = res.data?.scan;

      if (scanResult) {
        setActiveResult(scanResult);
      }
    } catch (err: unknown) {
      alert("Email scan failed: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      setScanning(false);
    }
  };

  const {
    totalAnalyzed: totalScanned,
    criticalCount,
    highCount,
    safeCount,
    otherUnclassifiedCount,
  } = computeEmailDashboardMetrics(providerScans);

  const [metricFilter, setMetricFilter] = useState<"all" | "critical" | "high" | "safe" | "other">("all");
  const [scanSearch, setScanSearch] = useState("");
  const [scanPage, setScanPage] = useState(1);
  const SCANS_PER_PAGE = 25;

  useEffect(() => {
    setMetricFilter("all");
    setScanPage(1);
  }, [activeProvider]);

  const displayedScans = useMemo(() => {
    const q = scanSearch.trim().toLowerCase();
    return providerScans.filter((s) => {
      if (q) {
        const hay = `${s.sender_address || ""} ${s.subject_redacted || ""} ${s.risk_level || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (metricFilter === "all") return true;
      const score = s.risk_score;
      const level = String(s.risk_level || "").toLowerCase();
      if (metricFilter === "critical") return typeof score === "number" && score >= 75;
      if (metricFilter === "high") return typeof score === "number" && score >= 50 && score < 75;
      if (metricFilter === "safe") return typeof score === "number" && score >= 0 && score < 25 && level !== "unknown" && level !== "unclassified";
      return !(typeof score === "number" && (score >= 50 || (score >= 0 && score < 25 && level !== "unknown" && level !== "unclassified")));
    });
  }, [providerScans, metricFilter, scanSearch]);

  const totalScanPages = Math.max(1, Math.ceil(displayedScans.length / SCANS_PER_PAGE));
  const pagedScans = useMemo(() => {
    const start = (Math.min(scanPage, totalScanPages) - 1) * SCANS_PER_PAGE;
    return displayedScans.slice(start, start + SCANS_PER_PAGE);
  }, [displayedScans, scanPage, totalScanPages]);

  return (
    <div className="space-y-6">
      {/* Phase 1: Gmail & Outlook Provider Switcher Tabs */}
      <div className="card" style={{ padding: "14px 18px" }}>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "stretch" }}>
          {(["gmail", "outlook"] as const).map((prov) => {
            const acc = prov === "gmail" ? gmailAccount : outlookAccount;
            const count = prov === "gmail" ? gmailScans.length : outlookScans.length;
            const isSelected = activeProvider === prov;
            const icon = prov === "gmail" ? "📧" : "📨";
            const label = prov === "gmail" ? "Gmail" : "Outlook";

            return (
              <button
                key={prov}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => setActiveProvider(prov)}
                style={{
                  flex: "1 1 240px",
                  textAlign: "left",
                  padding: "12px 16px",
                  borderRadius: 10,
                  cursor: "pointer",
                  border: isSelected ? "1.5px solid #38bdf8" : "1px solid rgba(148, 163, 184, 0.25)",
                  background: isSelected ? "rgba(56, 189, 248, 0.1)" : "rgba(15, 23, 42, 0.35)",
                  color: "inherit",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 12
                }}
              >
                <div>
                  <div style={{ fontWeight: 800, fontSize: 15 }}>
                    {icon} {label} ({count})
                  </div>
                  <div style={{ fontSize: 12, color: "var(--text-dim)", marginTop: 3 }}>
                    {acc ? acc.email_address : `No ${label} mailbox connected`}
                  </div>
                </div>
                <span className={`badge ${acc?.connection_status === "connected" ? "badge-safe" : acc ? "badge-high" : "badge-medium"}`}>
                  {acc ? acc.connection_status.toUpperCase() : "DISCONNECTED"}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Disconnected Provider State */}
      {!activeAccount && (
        <div className="card" style={{ borderLeft: "4px solid #f59e0b" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
            <div>
              <h3 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>
                {activeProvider === "gmail" ? "Gmail" : "Outlook"} Mailbox Not Connected
              </h3>
              <p style={{ color: "var(--text-dim)", fontSize: 13, margin: "6px 0 0" }}>
                Connect your {activeProvider === "gmail" ? "Google Gmail" : "Microsoft Outlook"} account to synchronize and batch-scan genuine incoming emails.
              </p>
              {connectError && (
                <p style={{ color: "#fca5a5", fontSize: 12.5, margin: "6px 0 0" }}>⚠️ {connectError}</p>
              )}
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button
                type="button"
                className="btn btn-primary"
                disabled={connectingProvider !== null}
                onClick={() => handleConnectProvider(activeProvider)}
              >
                {connectingProvider === activeProvider
                  ? "Connecting…"
                  : `Connect ${activeProvider === "gmail" ? "Gmail" : "Outlook"}`}
              </button>
              {onNavigateConnections && (
                <button type="button" className="btn btn-ghost" onClick={onNavigateConnections}>
                  Manage Email Accounts
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Metric Cards (Compact, Single-Row & Interactive) */}
      <div
        className="analytics-grid"
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))",
          gap: 10
        }}
      >
        {[
          {
            key: "all" as const,
            label: `${activeProvider === "gmail" ? "Gmail" : "Outlook"} Analyzed`,
            value: totalScanned,
            color: undefined,
            badge: "Inbox Guard",
            badgeClass: "badge-safe"
          },
          {
            key: "critical" as const,
            label: "Critical Phishing",
            value: criticalCount,
            color: "#DC2626",
            badge: "Immediate Threat",
            badgeClass: "badge-critical"
          },
          {
            key: "high" as const,
            label: "High-Risk Extortion",
            value: highCount,
            color: "#D97706",
            badge: "Caution Advised",
            badgeClass: "badge-high"
          },
          {
            key: "safe" as const,
            label: "Safe & Legitimate",
            value: safeCount,
            color: "#16A34A",
            badge: "No Threat Signals",
            badgeClass: "badge-safe"
          },
          {
            key: "other" as const,
            label: "Other / Unclassified",
            value: otherUnclassifiedCount,
            color: "#94A3B8",
            badge: "Low-Med / Unknown",
            badgeClass: "badge-medium"
          }
        ].map((card) => {
          const active = metricFilter === card.key;
          return (
            <button
              key={card.key}
              type="button"
              className="card"
              aria-pressed={active}
              onClick={() => setMetricFilter(active && card.key !== "all" ? "all" : card.key)}
              style={{
                textAlign: "left",
                padding: "10px 12px",
                cursor: "pointer",
                border: active ? "1.5px solid #38bdf8" : "1px solid rgba(148, 163, 184, 0.2)",
                background: active ? "rgba(56, 189, 248, 0.08)" : undefined,
                display: "flex",
                flexDirection: "column",
                gap: 4
              }}
            >
              <p className="metric-label" style={{ margin: 0, fontSize: 10.5 }}>{card.label}</p>
              <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: 6 }}>
                <div className="metric-value" style={{ color: card.color, fontSize: 22, margin: 0 }}>{card.value}</div>
                <span className={`badge ${card.badgeClass}`} style={{ fontSize: 9.5, padding: "2px 6px" }}>{card.badge}</span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Phase 2 & 3: Batch Scanning System + Batch History */}
      {activeAccount && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 12, marginBottom: 14 }}>
            <div>
              <h3 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>
                Batch Email Scan — {activeProvider === "gmail" ? "Gmail" : "Outlook"} ({activeAccount.email_address})
              </h3>
              <p style={{ color: "var(--text-dim)", fontSize: 12.5, margin: "4px 0 0" }}>
                Total scanned: <strong>{totalScanned}</strong>
                {pendingEstimate !== null && <> · Estimated remaining in mailbox: <strong>{pendingEstimate}</strong></>}
                {" "}· Batches run sequentially with duplicate protection.
              </p>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <label style={{ fontSize: 12, fontWeight: 700 }}>
                Batch size:{" "}
                <select
                  className="input-field"
                  aria-label="Batch size"
                  value={batchSize}
                  disabled={batchRunning}
                  onChange={(e) => setBatchSize(Number(e.target.value))}
                  style={{ width: 80, padding: "4px 8px", marginLeft: 4 }}
                >
                  {BATCH_SIZE_OPTIONS.map((sz) => (
                    <option key={sz} value={sz}>{sz}</option>
                  ))}
                </select>
              </label>

              <button
                type="button"
                className="btn btn-primary"
                disabled={batchRunning}
                onClick={() => runBatchScan()}
              >
                {batchRunning ? "Scanning Batches…" : "Scan All Unscanned Emails"}
              </button>

              {batchRunning && (
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => { cancelBatchRef.current = true; }}
                >
                  Stop
                </button>
              )}
            </div>
          </div>

          {batchProgressText && (
            <div style={{ padding: "8px 12px", background: "rgba(56, 189, 248, 0.12)", border: "1px solid #38bdf8", borderRadius: 6, fontSize: 13, marginBottom: 12 }}>
              ⏳ {batchProgressText}
            </div>
          )}

          {batchError && (
            <div style={{ padding: "10px 14px", background: "rgba(239, 68, 68, 0.12)", border: "1px solid #ef4444", borderRadius: 6, color: "#fca5a5", fontSize: 13, marginBottom: 12 }}>
              ⚠️ {batchError}
            </div>
          )}

          {/* Batch History */}
          {providerBatches.length > 0 && (
            <div style={{ marginTop: 12 }}>
              <div style={{ fontSize: 12, fontWeight: 700, textTransform: "uppercase", color: "var(--text-dim)", marginBottom: 8 }}>
                Batch History ({providerBatches.length}) — Click a batch to inspect its emails
              </div>
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Batch</th>
                      <th>Mailbox</th>
                      <th>Processed</th>
                      <th>Threats</th>
                      <th>Avg Confidence</th>
                      <th>Failed</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {providerBatches.map((b) => (
                      <tr
                        key={b.id}
                        onClick={() => setSelectedBatchId(b.id === selectedBatchId ? null : b.id)}
                        style={{
                          cursor: "pointer",
                          background: b.id === selectedBatchId ? "rgba(56, 189, 248, 0.08)" : undefined
                        }}
                      >
                        <td style={{ fontWeight: 700 }}>Batch {b.batch_number}</td>
                        <td style={{ fontSize: 12 }}>{b.mailbox_email}</td>
                        <td>{b.success_count} emails</td>
                        <td>{b.threats_detected}</td>
                        <td style={{ fontSize: 12 }}>
                          {typeof b.avg_model_confidence === "number" ? `${b.avg_model_confidence.toFixed(1)}%` : "Rules-only"}
                        </td>
                        <td>{b.failed_count}</td>
                        <td>
                          <span className={`badge ${b.status === "completed" ? "badge-safe" : b.status === "processing" ? "badge-medium" : "badge-critical"}`}>
                            {b.status.replace(/_/g, " ").toUpperCase()}
                          </span>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          {(b.status === "failed" || b.status === "completed_with_errors") && (
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ fontSize: 11.5 }}
                              disabled={batchRunning}
                              onClick={() => runBatchScan(b)}
                            >
                              Retry
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Selected Batch Inspection Panel */}
          {selectedBatch && (
            <div style={{ marginTop: 14, padding: 12, borderRadius: 8, background: "rgba(15, 23, 42, 0.45)", border: "1px solid rgba(56, 189, 248, 0.35)" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                <strong>
                  Batch {selectedBatch.batch_number} Details · {selectedBatch.provider.toUpperCase()} · {selectedBatchEmails.length} matched email(s)
                </strong>
                <button type="button" className="btn btn-ghost" style={{ fontSize: 11 }} onClick={() => setSelectedBatchId(null)}>
                  Close
                </button>
              </div>
              {selectedBatch.error_summary && (
                <p style={{ color: "#fca5a5", fontSize: 12.5, margin: "0 0 8px" }}>Error: {selectedBatch.error_summary}</p>
              )}
              {selectedBatchEmails.length === 0 ? (
                <p style={{ fontSize: 12.5, color: "var(--text-dim)", margin: 0 }}>
                  No new unique messages were added in this batch (duplicates skipped or batch empty).
                </p>
              ) : (
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, lineHeight: 1.6 }}>
                  {selectedBatchEmails.map((em) => (
                    <li key={em.id} onClick={() => setActiveResult(em)} style={{ cursor: "pointer" }}>
                      <strong>{em.sender_address}</strong> — {em.subject_redacted} ({em.risk_score} · {em.risk_level.toUpperCase()})
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      )}

      {/* Scanned Emails History Table (Strictly Isolated to Active Provider) */}
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, marginBottom: 16, flexWrap: "wrap" }}>
          <h3 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>
            {activeProvider === "gmail" ? "Gmail" : "Outlook"} Scanned Email Detections ({displayedScans.length}{metricFilter !== "all" || scanSearch ? ` of ${providerScans.length}` : ""})
          </h3>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <input
              type="text"
              className="input-field"
              aria-label="Search scanned emails"
              placeholder="Search sender, subject, or severity…"
              value={scanSearch}
              onChange={(e) => { setScanSearch(e.target.value); setScanPage(1); }}
              style={{ width: 220, margin: 0, padding: "6px 10px", fontSize: 12.5 }}
            />
            {(metricFilter !== "all" || scanSearch) && (
              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: 12 }}
                onClick={() => { setMetricFilter("all"); setScanSearch(""); setScanPage(1); }}
              >
                Clear ({providerScans.length})
              </button>
            )}
          </div>
        </div>

        {loadError && (
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, padding: "10px 14px", background: "rgba(239, 68, 68, 0.12)", border: "1px solid #ef4444", borderRadius: 6, color: "#fca5a5", fontSize: 13, marginBottom: 14 }}>
            <span>⚠️ Synchronization failed — {loadError}</span>
            <button type="button" className="btn btn-ghost" style={{ fontSize: 12, whiteSpace: "nowrap" }} onClick={loadScans}>
              Retry
            </button>
          </div>
        )}

        {loading ? (
          <p style={{ color: "var(--text-dim)", fontSize: 13 }}>Loading email scan records…</p>
        ) : !activeAccount ? (
          <p style={{ color: "var(--text-dim)", fontSize: 13 }}>
            Connect your {activeProvider === "gmail" ? "Gmail" : "Outlook"} mailbox above to view synchronized emails.
          </p>
        ) : providerScans.length === 0 ? (
          <p style={{ color: "var(--text-dim)", fontSize: 13 }}>
            No {activeProvider === "gmail" ? "Gmail" : "Outlook"} emails synchronized yet. Click <strong>Scan All Unscanned Emails</strong> above to audit your inbox.
          </p>
        ) : (
          <>
          <div className="table-responsive">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Sender</th>
                  <th>Subject</th>
                  <th>Risk Score</th>
                  <th>Model Confidence</th>
                  <th>Indicators</th>
                  <th>Scanned At</th>
                </tr>
              </thead>
              <tbody>
                {pagedScans.map((s) => (
                  <tr key={s.id} onClick={() => setActiveResult(s)} style={{ cursor: "pointer" }}>
                    <td style={{ fontWeight: 600 }}>{s.sender_address}</td>
                    <td>{s.subject_redacted}</td>
                    <td>
                      <span className={`badge badge-${s.risk_level}`}>
                        {s.risk_score} · {s.risk_level.toUpperCase()}
                      </span>
                    </td>
                    <td style={{ fontSize: 12, color: "var(--text-dim)" }}>
                      {typeof s.model_confidence === "number"
                        ? `${s.model_confidence.toFixed(1)}% (${s.confidence_level || "calibrated"})`
                        : "Deterministic rules"}
                    </td>
                    <td style={{ fontSize: 12, color: "var(--text-dim)" }}>
                      {s.indicators.length > 0 ? `${s.indicators.length} signals` : "Clean"}
                    </td>
                    <td style={{ fontSize: 12, color: "var(--text-dim)" }}>
                      {new Date(s.scanned_at || s.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {totalScanPages > 1 && (
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 12, fontSize: 12.5, color: "var(--text-dim)" }}>
              <span>Page {Math.min(scanPage, totalScanPages)} of {totalScanPages}</span>
              <div style={{ display: "flex", gap: 8 }}>
                <button type="button" className="btn btn-ghost" disabled={scanPage <= 1} onClick={() => setScanPage((p) => Math.max(1, p - 1))}>
                  Previous
                </button>
                <button type="button" className="btn btn-ghost" disabled={scanPage >= totalScanPages} onClick={() => setScanPage((p) => Math.min(totalScanPages, p + 1))}>
                  Next
                </button>
              </div>
            </div>
          )}
          </>
        )}
      </div>

      {/* Active Scan Result Card */}
      {activeResult && (
        <div
          className="card"
          style={{
            borderLeft: `4px solid ${activeResult.risk_score >= 50 ? "var(--risk-critical-text)" : "var(--risk-safe-text)"}`,
            background: activeResult.risk_score >= 50 ? "rgba(239, 68, 68, 0.08)" : "rgba(16, 185, 129, 0.06)"
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
            <div>
              <span className={`badge badge-${activeResult.risk_level}`} style={{ fontSize: 12 }}>
                {activeResult.risk_level.toUpperCase()} RISK · SCORE {activeResult.risk_score}/100
              </span>
              <h3 style={{ fontSize: 17, fontWeight: 800, marginTop: 6, marginBottom: 2 }}>
                {activeResult.subject_redacted}
              </h3>
              <p style={{ fontSize: 12, color: "var(--text-dim)", margin: 0 }}>From: {activeResult.sender_address}</p>
            </div>
            <button type="button" className="btn btn-ghost" style={{ fontSize: 11 }} onClick={() => setActiveResult(null)}>
              ✕ Dismiss
            </button>
          </div>

          <p style={{ fontSize: 13.5, color: "var(--text-sub)", lineHeight: 1.5, marginBottom: 14 }}>
            {activeResult.explanation}
          </p>

          {activeResult.indicators.length > 0 && (
            <div style={{ marginBottom: 14 }}>
              <div style={{ fontSize: 11, fontWeight: 700, textTransform: "uppercase", color: "var(--text-dim)", marginBottom: 6 }}>
                Detected Risk Indicators:
              </div>
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13, color: "var(--risk-critical-text)", lineHeight: 1.6 }}>
                {activeResult.indicators.map((ind, i) => (
                  <li key={i}>
                    <strong>[{ind.indicator_type}]</strong> {ind.description}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {activeResult.recommended_actions.length > 0 && (
            <div>
              <div style={{ fontSize: 11, fontWeight: 700, textTransform: "uppercase", color: "var(--text-dim)", marginBottom: 6 }}>
                Safety Recommendations:
              </div>
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13, color: "var(--risk-safe-text)", lineHeight: 1.6 }}>
                {activeResult.recommended_actions.map((act, i) => (
                  <li key={i}>{act}</li>
                ))}
              </ul>
            </div>
          )}

          <AiInsightsPanel
            module="email"
            verdict={activeResult.risk_level}
            riskScore={activeResult.risk_score}
            contextLabel={activeResult.id}
            evidence={{
              sender: activeResult.sender_address,
              subject: activeResult.subject_redacted,
              explanation: activeResult.explanation,
              indicators: activeResult.indicators,
            }}
          />
        </div>
      )}

      {/* Manual Email Inspection Tool (Preserved, Separated from Mailbox Batches) */}
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
          <div>
            <h3 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>Inspect Suspicious Email (Manual)</h3>
            <p style={{ color: "#64748B", fontSize: 12.5, margin: "4px 0 0" }}>
              Test any ad-hoc message, invoice, or notification before clicking links or replying.
            </p>
          </div>
        </div>

        <form onSubmit={handleScanSubmit} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
            <div>
              <label style={{ fontSize: 11, fontWeight: 700, display: "block", marginBottom: 4 }}>Sender (From)</label>
              <input
                type="text"
                className="input-field"
                style={{ width: "100%" }}
                placeholder="Support <alerts@paypal-security.xyz>"
                required
                value={sender}
                onChange={(e) => setSender(e.target.value)}
              />
            </div>
            <div>
              <label style={{ fontSize: 11, fontWeight: 700, display: "block", marginBottom: 4 }}>Subject</label>
              <input
                type="text"
                className="input-field"
                style={{ width: "100%" }}
                placeholder="Urgent account security verification"
                required
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
              />
            </div>
          </div>

          <div>
            <label style={{ fontSize: 11, fontWeight: 700, display: "block", marginBottom: 4 }}>Email Body Text</label>
            <textarea
              className="input-field"
              style={{ width: "100%", height: 80, resize: "vertical", fontFamily: "inherit" }}
              placeholder="Paste email content, message body, or extortion instructions here…"
              value={bodyText}
              onChange={(e) => setBodyText(e.target.value)}
            />
          </div>

          <button type="submit" className="btn btn-primary" style={{ alignSelf: "flex-start" }} disabled={scanning}>
            {scanning ? "Analyzing Threat Indicators…" : "🛡️ Audit Email Content"}
          </button>
        </form>
      </div>
    </div>
  );
};
