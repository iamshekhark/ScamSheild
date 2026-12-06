import React, { useState, useEffect } from "react";
import { supabase, localMockClient, isLiveSupabaseConfigured, withTimeout, DATA_TIMEOUT_MS, EDGE_FUNCTION_TIMEOUT_MS } from "../lib/supabase";
import type { ConnectedEmailAccount } from "../lib/supabase";
import { initiateEmailOAuth, completeEmailOAuth, extractEdgeFunctionError, OAuthInitiationError, sanitizeOAuthDiagnostic } from "../lib/oauthHelper";

interface EmailConnectionsProps {
  userId: string;
  onRefreshScans?: () => void;
  cachedAccounts?: ConnectedEmailAccount[];
  accountsLoaded?: boolean;
  onAccountsUpdated?: (accounts: ConnectedEmailAccount[]) => void;
}

export const EmailConnections: React.FC<EmailConnectionsProps> = ({
  userId,
  onRefreshScans,
  cachedAccounts,
  accountsLoaded = false,
  onAccountsUpdated
}) => {
  const [accounts, setAccounts] = useState<ConnectedEmailAccount[]>(cachedAccounts || []);
  const [loading, setLoading] = useState(!accountsLoaded);
  const [connectingProvider, setConnectingProvider] = useState<string | null>(null);

  const updateAccountsState = (updater: ConnectedEmailAccount[] | ((prev: ConnectedEmailAccount[]) => ConnectedEmailAccount[])) => {
    setAccounts((prev) => {
      const next = typeof updater === "function" ? updater(prev) : updater;
      onAccountsUpdated?.(next);
      return next;
    });
  };

  // Status and concise error/feedback banner
  const [bannerMessage, setBannerMessage] = useState<{
    type: "info" | "success" | "warning" | "error";
    title?: string;
    text: string;
  } | null>(null);

  useEffect(() => {
    if (userId) {
      if (!accountsLoaded) {
        loadAccounts();
      }
      checkOAuthCallback();
    }
  }, [userId]);

  const checkOAuthCallback = async () => {
    const urlParams = new URLSearchParams(window.location.search);
    const code = urlParams.get("code");
    const state = urlParams.get("state");
    const errorParam = urlParams.get("error");
    const errorDesc = urlParams.get("error_description");
    const oauthStatus = urlParams.get("oauth_status");
    const connectedEmail = urlParams.get("email");
    const connectedProv = urlParams.get("provider");

    // Case 1: Backend direct redirect callback completed (Architecture B)
    if (oauthStatus === "success") {
      setBannerMessage({
        type: "success",
        title: "Mailbox Connected",
        text: `Successfully connected ${connectedProv?.toUpperCase() || "email"} mailbox (${connectedEmail || "verified account"}) with real-time scam protection!`
      });
      window.history.replaceState({}, document.title, window.location.pathname);
      sessionStorage.removeItem("scamshield_oauth_pending");
      await loadAccounts();
      if (onRefreshScans) onRefreshScans();
      return;
    }

    // Case 2: Cancellation or denied permissions
    if (errorParam) {
      const isDenied = errorParam === "access_denied" || (errorDesc && errorDesc.toLowerCase().includes("denied"));
      setBannerMessage({
        type: isDenied ? "warning" : "error",
        title: isDenied ? "Authorization Cancelled" : "OAuth Handshake Error",
        text: isDenied
          ? "Authorization was cancelled by user. No mailbox permissions were granted."
          : `OAuth authorization failed: ${errorDesc || errorParam}`
      });
      sessionStorage.removeItem("scamshield_oauth_pending");
      window.history.replaceState({}, document.title, window.location.pathname);
      return;
    }

    // Case 3: Frontend callback handoff (Architecture A)
    if (code && state) {
      try {
        const storedStr = sessionStorage.getItem("scamshield_oauth_pending");
        let pendingProvider = "gmail";
        let storedState = "";
        let codeVerifier = "";

        if (storedStr) {
          try {
            const pending = JSON.parse(storedStr);
            pendingProvider = pending.provider;
            storedState = pending.state;
            codeVerifier = pending.codeVerifier || "";
            if (pending.expiresAt && Date.now() > pending.expiresAt) {
              throw new Error("OAuth authorization session timed out. Please initiate connection again.");
            }
          } catch (e: any) {
            console.warn("[OAuth] Pending session parse error:", e);
          }
        }

        // If client session storage has state, ensure it matches to prevent CSRF
        if (storedState && storedState !== state) {
          throw new Error("OAuth state parameter mismatch (potential cross-site forgery). Connection rejected.");
        }

        setConnectingProvider(pendingProvider);
        setBannerMessage({
          type: "info",
          title: "Connecting Mailbox",
          text: `Exchanging authorization code with ${pendingProvider.toUpperCase()} and establishing read-only protection...`
        });

        const completeData = await completeEmailOAuth({
          provider: pendingProvider,
          code,
          state,
          codeVerifier,
          redirectUri: window.location.origin + window.location.pathname,
          userId,
          supabaseClient: supabase,
          isLiveConfigured: isLiveSupabaseConfigured
        });

        sessionStorage.removeItem("scamshield_oauth_pending");
        window.history.replaceState({}, document.title, window.location.pathname);

        const email = completeData?.account?.email_address || "verified account";
        const scannedCount = completeData?.scannedCount || 0;
        await loadAccounts();
        if (onRefreshScans) onRefreshScans();

        setBannerMessage({
          type: "success",
          title: "Mailbox Connected & Protected",
          text: `Successfully connected ${pendingProvider.toUpperCase()} mailbox (${email})! Audited ${scannedCount} incoming emails for phishing and fraudulent links.`
        });
      } catch (err: unknown) {
        setBannerMessage({
          type: "error",
          title: "OAuth Connection Failed",
          text: err instanceof Error ? err.message : String(err)
        });
      } finally {
        setConnectingProvider(null);
      }
    }
  };

  const loadAccounts = async () => {
    if (!accountsLoaded) setLoading(true);
    try {
      // Security: Strictly query only non-sensitive mailbox attributes without token secrets
      const { data, error } = await withTimeout<any>(
        supabase
          .from("connected_email_accounts")
          .select("id, user_id, provider, provider_account_id, email_address, connection_status, granted_scopes, monitoring_enabled, last_successful_sync_at, last_error_code, created_at, updated_at")
          .eq("user_id", userId)
          .order("created_at", { ascending: false }),
        DATA_TIMEOUT_MS,
        "Timed out loading connected email accounts."
      );

      if (error) throw error;

      if (data) {
        // Enforce zero demo data: display strictly authentic verified connected accounts
        const realAccounts = (data as ConnectedEmailAccount[]).filter(
          (a) => a.id !== "acc-gmail-01" && a.user_id !== "demo-user"
        );
        updateAccountsState(realAccounts);
      }
    } catch (err) {
      console.warn("Failed to load email accounts:", err);
      setBannerMessage({
        type: "error",
        title: "Failed to Load Mailboxes",
        text: sanitizeOAuthDiagnostic(err)
      });
    } finally {
      setLoading(false);
    }
  };

  const handleStartOAuth = async (provider: "gmail" | "outlook") => {
    if (!userId) {
      setBannerMessage({
        type: "error",
        title: "Authentication Required",
        text: "Please sign in to your ScamShield account before connecting a mailbox."
      });
      return;
    }

    if (connectingProvider) return; // Prevent duplicate clicks

    setConnectingProvider(provider);
    setBannerMessage({
      type: "info",
      title: "Opening Authorization",
      text: `Connecting to ${provider === "gmail" ? "Google" : "Microsoft"} login...`
    });

    try {
      const redirectUri = window.location.origin + window.location.pathname;
      const result = await initiateEmailOAuth({
        provider,
        redirectUri,
        supabaseClient: supabase,
        localClient: localMockClient,
        isLiveConfigured: isLiveSupabaseConfigured
      });

      // Concise error handling when provider secrets are unconfigured
      if (!result.configured || !result.authUrl) {
        setBannerMessage({
          type: "error",
          title: `${provider === "gmail" ? "Google" : "Microsoft"} OAuth Not Configured`,
          text: result.error || `Server credentials for ${provider.toUpperCase()} are not configured. Set ${provider === "gmail" ? "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET" : "MICROSOFT_CLIENT_ID and MICROSOFT_CLIENT_SECRET"} in Supabase project secrets.`
        });
        setConnectingProvider(null);
        return;
      }

      // Store state securely in sessionStorage for CSRF validation upon return
      sessionStorage.setItem(
        "scamshield_oauth_pending",
        JSON.stringify({
          provider,
          state: result.state,
          codeVerifier: result.codeVerifier,
          expiresAt: Date.now() + 10 * 60 * 1000
        })
      );

      // Redirect user directly to provider's official authorization page
      window.location.href = result.authUrl;
    } catch (err: unknown) {
      const categoryLabel = err instanceof OAuthInitiationError ? err.category.replace(/_/g, " ") : "Connection Error";
      setBannerMessage({
        type: "error",
        title: `Connection Failed (${categoryLabel})`,
        text: `Failed to initiate ${provider.toUpperCase()} connection: ${sanitizeOAuthDiagnostic(err)}`
      });
      setConnectingProvider(null);
    }
  };

  const handleToggleMonitoring = async (account: ConnectedEmailAccount) => {
    const newStatus = !account.monitoring_enabled;
    const { error } = await supabase
      .from("connected_email_accounts")
      .upsert({ ...account, monitoring_enabled: newStatus, updated_at: new Date().toISOString() });

    if (!error) {
      updateAccountsState((prev) => prev.map((a) => (a.id === account.id ? { ...a, monitoring_enabled: newStatus } : a)));
    }
  };

  const handleDisconnect = async (accountId: string) => {
    if (!confirm("Are you sure you want to disconnect this email account? ScamShield will stop inspecting its incoming messages.")) {
      return;
    }
    try {
      const res = await withTimeout<any>(
        supabase.functions.invoke("disconnect-email-account", {
          body: { accountId, userId }
        }),
        EDGE_FUNCTION_TIMEOUT_MS,
        "Disconnect request timed out."
      );

      if (res?.error) {
        const details = await extractEdgeFunctionError(res.error);
        throw new Error(sanitizeOAuthDiagnostic(details.serverError || res.error.message));
      }

      updateAccountsState((prev) => prev.filter((a) => a.id !== accountId));
      setBannerMessage({
        type: "info",
        title: "Account Disconnected",
        text: "The mailbox has been disconnected and stored credentials have been revoked."
      });
    } catch (err: unknown) {
      setBannerMessage({
        type: "error",
        title: "Disconnect Failed",
        text: sanitizeOAuthDiagnostic(err)
      });
    }
  };

  const handleSyncAccount = async (accountId: string) => {
    setBannerMessage({
      type: "info",
      title: "Auditing Mailbox",
      text: "Inspecting latest incoming messages for phishing, sender spoofing, and malicious links..."
    });

    try {
      const res = await withTimeout<any>(
        supabase.functions.invoke("sync-email-account", {
          body: { accountId, userId }
        }),
        15000,
        "Mailbox sync request timed out."
      );

      await loadAccounts();

      if (!res?.error && res?.data?.success) {
        const total = res.data?.totalScanned ?? 0;
        setBannerMessage({
          type: "success",
          title: "Mailbox Audit Complete",
          text: `Mailbox synchronized! Analyzed ${total} incoming message(s). Check the Email Protection tab for threat telemetry.`
        });
        if (onRefreshScans) onRefreshScans();
      } else {
        const details = res?.error ? await extractEdgeFunctionError(res.error) : null;
        const rawErr = details?.serverError || res?.error?.message || res?.data?.error || "Failed to sync mailbox.";
        setBannerMessage({
          type: "error",
          title: "Sync Failed",
          text: sanitizeOAuthDiagnostic(rawErr)
        });
      }
    } catch (err: unknown) {
      await loadAccounts();
      setBannerMessage({
        type: "error",
        title: "Sync Failed",
        text: sanitizeOAuthDiagnostic(err)
      });
    }
  };

  return (
    <div className="space-y-6">
      {/* Dynamic Status / Notification Banner */}
      {bannerMessage && (
        <div
          className="card"
          style={{
            borderLeft: `4px solid ${
              bannerMessage.type === "success"
                ? "var(--accent-emerald, #10B981)"
                : bannerMessage.type === "warning"
                ? "#F59E0B"
                : bannerMessage.type === "error"
                ? "var(--accent-rose, #EF4444)"
                : "var(--accent-cyan, #06B6D4)"
            }`,
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-start",
            gap: 12
          }}
        >
          <div>
            {bannerMessage.title && (
              <h4 style={{ margin: "0 0 4px 0", fontSize: 14, fontWeight: 700 }}>
                {bannerMessage.title}
              </h4>
            )}
            <p style={{ margin: 0, fontSize: 13, color: "var(--text-sub)" }}>{bannerMessage.text}</p>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: "4px 8px", fontSize: 11 }}
            onClick={() => setBannerMessage(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Overview Banner */}
      <div className="card" style={{ borderLeft: "4px solid var(--accent-cyan)" }}>
        <h2 style={{ fontSize: 18, fontWeight: 800, marginBottom: 6 }}>Connect Your Email Accounts</h2>
        <p style={{ color: "var(--text-sub)", fontSize: 13.5, lineHeight: 1.5, margin: 0 }}>
          ScamShield integrates with your Gmail and Microsoft Outlook accounts using official OAuth 2.0. We request
          strictly <strong>read-only</strong> permissions (<code>gmail.readonly</code> & <code>Mail.Read</code>) to
          audit incoming links and sender headers. ScamShield <strong>never</strong> asks for your password and has{" "}
          <strong>zero</strong> write, send, or delete privileges.
        </p>
      </div>

      {/* OAuth Connection Cards */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: 16 }}>
        {/* Gmail Card */}
        <div className="card" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
              <span style={{ fontSize: 28 }}>✉️</span>
              <div>
                <h3 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>Google Gmail</h3>
                <span className="badge badge-safe" style={{ fontSize: 10 }}>OAuth 2.0 · Read-Only</span>
              </div>
            </div>
            <p style={{ fontSize: 12.5, color: "#64748B", lineHeight: 1.5 }}>
              Connect your personal or Google Workspace inbox. ScamShield continuously monitors incoming mail for brand
              impersonators and suspicious links.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            style={{ marginTop: 16, width: "100%" }}
            onClick={() => handleStartOAuth("gmail")}
            disabled={connectingProvider !== null}
          >
            {connectingProvider === "gmail" ? "Connecting Gmail…" : "Connect Gmail"}
          </button>
        </div>

        {/* Outlook Card */}
        <div className="card" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
              <span style={{ fontSize: 28 }}>📬</span>
              <div>
                <h3 style={{ fontSize: 16, fontWeight: 800, margin: 0 }}>Microsoft Outlook</h3>
                <span className="badge badge-safe" style={{ fontSize: 10 }}>Graph API · Read-Only</span>
              </div>
            </div>
            <p style={{ fontSize: 12.5, color: "#64748B", lineHeight: 1.5 }}>
              Connect your Outlook.com, Hotmail, or Microsoft 365 mailbox to defend against financial invoice fraud and
              credential phishing.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            style={{ marginTop: 16, width: "100%", background: "#0284C7" }}
            onClick={() => handleStartOAuth("outlook")}
            disabled={connectingProvider !== null}
          >
            {connectingProvider === "outlook" ? "Connecting Outlook…" : "Connect Outlook"}
          </button>
        </div>
      </div>

      {/* Connected Accounts List */}
      <div className="card">
        <h3 style={{ fontSize: 16, fontWeight: 800, marginBottom: 16 }}>Connected Mailboxes ({accounts.length})</h3>

        {loading ? (
          <p style={{ color: "#64748B", fontSize: 13 }}>Loading connected accounts…</p>
        ) : accounts.length === 0 ? (
          <p style={{ color: "#64748B", fontSize: 13 }}>
            No email accounts connected yet. Choose Gmail or Outlook above to connect your mailbox with real-time phishing defense.
          </p>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {accounts.map((acc) => (
              <div
                key={acc.id}
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 12,
                  padding: "14px 16px",
                  borderRadius: 8,
                  border: "1px solid var(--border-subtle)",
                  background: "var(--bg-surface)"
                }}
              >
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ fontWeight: 800, fontSize: 14 }}>{acc.email_address}</span>
                    <span className="badge badge-safe" style={{ textTransform: "uppercase" }}>
                      {acc.provider}
                    </span>
                    <span className={`badge ${acc.connection_status === "connected" ? "badge-safe" : "badge-critical"}`}>
                      {acc.connection_status}
                    </span>
                  </div>
                  <div style={{ fontSize: 11.5, color: "var(--text-dim)", marginTop: 4 }}>
                    Last Sync: {acc.last_successful_sync_at ? new Date(acc.last_successful_sync_at).toLocaleString() : "Never"}
                    {" · "}
                    Scope: <code>{acc.granted_scopes?.[0] || "read-only"}</code>
                  </div>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ fontSize: 12, padding: "6px 12px" }}
                    onClick={() => handleSyncAccount(acc.id)}
                  >
                    🔄 Sync Now
                  </button>

                  <button
                    type="button"
                    className={`btn ${acc.monitoring_enabled ? "btn-secondary" : "btn-primary"}`}
                    style={{ fontSize: 12, padding: "6px 12px" }}
                    onClick={() => handleToggleMonitoring(acc)}
                  >
                    {acc.monitoring_enabled ? "Pause Protection" : "Enable Protection"}
                  </button>

                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ fontSize: 12, padding: "6px 12px", color: "var(--accent-rose)" }}
                    onClick={() => handleDisconnect(acc.id)}
                  >
                    Disconnect
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
