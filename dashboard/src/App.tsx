import React, { Suspense, lazy, useCallback, useEffect, useRef, useState } from "react";
import {
  supabase,
  localMockClient,
  isLiveSupabaseConfigured,
  getVerifiedCloudSession,
  withTimeout,
  AUTH_TIMEOUT_MS,
  DATA_TIMEOUT_MS
} from "./lib/supabase";
import type { ScanRecord, UserPreferences, ConnectedEmailAccount, EmailScanResult } from "./lib/supabase";
import { AuthModal, type AuthModalMode } from "./components/AuthModal";

// Code-split heavy dashboard tabs so the sign-in / landing screen loads immediately
const Overview = lazy(() => import("./components/Overview").then((m) => ({ default: m.Overview })));
const RiskAnalytics = lazy(() => import("./components/RiskAnalytics").then((m) => ({ default: m.RiskAnalytics })));
const AiInsights = lazy(() => import("./components/AiInsights").then((m) => ({ default: m.AiInsights })));
const ScanHistory = lazy(() => import("./components/ScanHistory").then((m) => ({ default: m.ScanHistory })));
const ProfileSettings = lazy(() => import("./components/ProfileSettings").then((m) => ({ default: m.ProfileSettings })));
const EmailConnections = lazy(() => import("./components/EmailConnections").then((m) => ({ default: m.EmailConnections })));
const EmailProtection = lazy(() => import("./components/EmailProtection").then((m) => ({ default: m.EmailProtection })));
const NotificationSettings = lazy(() => import("./components/NotificationSettings").then((m) => ({ default: m.NotificationSettings })));
const PaymentVerification = lazy(() => import("./components/PaymentVerification").then((m) => ({ default: m.PaymentVerification })));
const WebsiteInspector = lazy(() => import("./components/WebsiteInspector").then((m) => ({ default: m.WebsiteInspector })));
const ShadowEvaluation = lazy(() => import("./components/ShadowEvaluation").then((m) => ({ default: m.ShadowEvaluation })));
const WebsiteActivity = lazy(() => import("./components/WebsiteActivity").then((m) => ({ default: m.WebsiteActivity })));
const ExtensionConnect = lazy(() => import("./components/ExtensionConnect").then((m) => ({ default: m.ExtensionConnect })));

type Tab =
  | "overview"
  | "website-activity"
  | "extension-connect"
  | "website-inspector"
  | "shadow-evaluation"
  | "payment-verification"
  | "email-connections"
  | "email-protection"
  | "notifications"
  | "analytics"
  | "insights"
  | "history"
  | "settings";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<Tab>(() => {
    try {
      const params = new URLSearchParams(window.location.search);
      const tabParam = params.get("tab");
      if (tabParam === "activity") return "website-activity";
      if (tabParam === "connect") return "extension-connect";
      if (tabParam === "settings") return "settings";
      if (params.has("code") || params.has("error") || params.has("state")) {
        return "email-connections";
      }
    } catch {
      // fallback
    }
    return "overview";
  });
  const [user, setUser] = useState<{ id: string; email?: string } | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [connectedAccounts, setConnectedAccounts] = useState<ConnectedEmailAccount[]>([]);
  const [accountsLoaded, setAccountsLoaded] = useState(false);
  const [emailScans, setEmailScans] = useState<EmailScanResult[]>([]);
  const [emailScansLoaded, setEmailScansLoaded] = useState(false);
  const [selectedEmailProvider, setSelectedEmailProvider] = useState<"gmail" | "outlook">("gmail");
  const [loading, setLoading] = useState(true);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [focusedScanId, setFocusedScanId] = useState<string | null>(null);
  const [historyRiskFilter, setHistoryRiskFilter] = useState<string | null>(null);
  const [theme, setTheme] = useState<"system" | "light" | "dark">(() => {
    try {
      const saved = localStorage.getItem("scamshield_theme");
      if (saved === "light" || saved === "dark" || saved === "system") return saved;
    } catch {
      // fallback
    }
    return "dark";
  });

  useEffect(() => {
    try {
      localStorage.setItem("scamshield_theme", theme);
    } catch {
      // ignore storage errors
    }
    const resolved =
      theme === "system"
        ? window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
          ? "light"
          : "dark"
        : theme;
    document.documentElement.setAttribute("data-theme", resolved);
  }, [theme]);
  const [preferences, setPreferences] = useState<UserPreferences>({
    save_scan_history: true,
    allow_ai_analysis: true,
    allow_anonymous_telemetry: false
  });

  // Auth modal states
  const [showAuthModal, setShowAuthModal] = useState(false);
  const [authMode, setAuthMode] = useState<AuthModalMode>("signin");

  // Refs to prevent duplicate requests, race conditions, and split-brain local/cloud state
  const activeUserIdRef = useRef<string | null>(null);
  const isLocalSessionRef = useRef<boolean>(!isLiveSupabaseConfigured);
  const loadSeqRef = useRef<number>(0);

  const loadUserData = useCallback(async (userId: string, useLocal = isLocalSessionRef.current) => {
    const seq = ++loadSeqRef.current;
    // Only show blocking loader on initial transition into an authenticated view
    if (activeUserIdRef.current !== userId) {
      setLoading(true);
    }

    const client = useLocal ? localMockClient : supabase;
    try {
      const [scanRes, prefRes, payRes, emailRes, shadowRes] = await withTimeout(
        Promise.all([
          client
            .from("scan_history")
            .select("*")
            .eq("user_id", userId)
            .order("created_at", { ascending: false })
            .limit(200),
          client
            .from("user_preferences")
            .select("*")
            .eq("user_id", userId)
            .maybeSingle(),
          useLocal
            ? Promise.resolve({ data: [] })
            : client
                .from("payment_scan_results")
                .select("*")
                .eq("user_id", userId)
                .order("created_at", { ascending: false })
                .limit(100),
          useLocal
            ? Promise.resolve({ data: [] })
            : client
                .from("email_scan_results")
                .select("*")
                .eq("user_id", userId)
                .order("created_at", { ascending: false })
                .limit(100),
          useLocal
            ? Promise.resolve({ data: [] })
            : client
                .from("shadow_observations")
                .select("observation_id, privacy_safe_url, registrable_domain, production_verdict, production_score, deterministic_rule_ids, created_at")
                .order("created_at", { ascending: false })
                .limit(100),
        ]),
        DATA_TIMEOUT_MS,
        "Timed out loading dashboard telemetry."
      );

      // Ignore stale responses if user signed out or switched account
      if (seq !== loadSeqRef.current) return;

      const combinedScans: ScanRecord[] = [];
      if (scanRes?.data) {
        const realScans = (scanRes.data as ScanRecord[]).filter(
          (s) => s.user_id !== "demo-user" && !["scan-001", "scan-002", "scan-003", "scan-004"].includes(s.id)
        );
        combinedScans.push(...realScans);
      }

      if (payRes?.data && Array.isArray(payRes.data)) {
        for (const p of payRes.data as Array<{
          id: string; user_id: string; input_type: string; normalized_payee?: string; payment_domain?: string;
          risk_score: number; risk_level: ScanRecord["risk_level"]; detection_method: string;
          indicators?: Array<{ evidence_type?: string; description?: string }>;
          explanation?: string; created_at: string;
        }>) {
          const method: ScanRecord["detection_method"] =
            p.detection_method === "ai" || p.detection_method === "hybrid" ? p.detection_method : "rules";
          const sev: "low" | "medium" | "high" | "critical" =
            p.risk_level === "critical" || p.risk_level === "high" || p.risk_level === "medium" ? p.risk_level : "low";
          combinedScans.push({
            id: `pay_${p.id}`,
            user_id: p.user_id,
            scan_type: p.input_type === "payment_url" ? "url" : "message",
            submitted_content: p.normalized_payee || p.payment_domain || p.input_type,
            normalized_domain: p.payment_domain || p.normalized_payee || undefined,
            risk_score: p.risk_score,
            risk_level: p.risk_level,
            detection_method: method,
            indicators: (p.indicators || []).map((ind) => ({
              indicator_type: ind.evidence_type || "PAYMENT_SIGNAL",
              description: ind.description || "",
              severity: sev,
            })),
            explanation: p.explanation || "",
            recommended_actions: [],
            created_at: p.created_at,
          });
        }
      }

      if (emailRes?.data && Array.isArray(emailRes.data)) {
        for (const em of emailRes.data as Array<{
          id: string; user_id: string; sender_email?: string; sender_domain?: string; subject?: string;
          risk_score: number; risk_level: ScanRecord["risk_level"]; detection_method: string;
          indicators?: Array<{ indicator_type?: string; description?: string; severity?: "low" | "medium" | "high" | "critical" }>;
          explanation?: string; created_at: string;
        }>) {
          const method: ScanRecord["detection_method"] =
            em.detection_method === "ai" || em.detection_method === "hybrid" ? em.detection_method : "rules";
          const sev: "low" | "medium" | "high" | "critical" =
            em.risk_level === "critical" || em.risk_level === "high" || em.risk_level === "medium" ? em.risk_level : "low";
          combinedScans.push({
            id: `email_${em.id}`,
            user_id: em.user_id,
            scan_type: "email",
            submitted_content: em.subject || em.sender_email || "Email scan",
            normalized_domain: em.sender_domain || em.sender_email || undefined,
            risk_score: em.risk_score,
            risk_level: em.risk_level,
            detection_method: method,
            indicators: (em.indicators || []).map((ind) => ({
              indicator_type: ind.indicator_type || "EMAIL_SIGNAL",
              description: ind.description || "",
              severity: ind.severity || sev,
            })),
            explanation: em.explanation || "",
            recommended_actions: [],
            created_at: em.created_at,
          });
        }
      }

      if (shadowRes?.data && Array.isArray(shadowRes.data)) {
        for (const sh of shadowRes.data as Array<{
          observation_id: string; privacy_safe_url: string; registrable_domain: string;
          production_verdict: string; production_score: number; deterministic_rule_ids?: string[]; created_at: string;
        }>) {
          const level: ScanRecord["risk_level"] =
            sh.production_score >= 85 ? "critical" : sh.production_score >= 65 ? "high" : sh.production_score >= 40 ? "medium" : "low";
          combinedScans.push({
            id: `web_${sh.observation_id}`,
            user_id: userId,
            scan_type: "url",
            submitted_content: sh.privacy_safe_url,
            normalized_domain: sh.registrable_domain,
            risk_score: sh.production_score,
            risk_level: level,
            detection_method: "rules",
            indicators: (sh.deterministic_rule_ids || []).map((id) => ({
              indicator_type: id,
              description: id,
              severity: level,
            })),
            explanation: sh.production_verdict,
            recommended_actions: [],
            created_at: sh.created_at,
          });
        }
      }

      combinedScans.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
      setScans(combinedScans);

      if (prefRes?.data) {
        setPreferences({
          save_scan_history: prefRes.data.save_scan_history ?? true,
          allow_ai_analysis: prefRes.data.allow_ai_analysis ?? true,
          allow_anonymous_telemetry: prefRes.data.allow_anonymous_telemetry ?? false
        });
      }
    } catch (err) {
      if (seq === loadSeqRef.current) {
        console.warn("Failed to query user data:", err);
      }
    } finally {
      if (seq === loadSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  const applyAuthenticatedSession = useCallback((sessionUser: { id: string; email?: string }, isLocal: boolean) => {
    isLocalSessionRef.current = isLocal;
    const prevUserId = activeUserIdRef.current;
    activeUserIdRef.current = sessionUser.id;
    setUser({ id: sessionUser.id, email: sessionUser.email });
    if (prevUserId !== sessionUser.id) {
      void loadUserData(sessionUser.id, isLocal);
    } else {
      setLoading(false);
    }
  }, [loadUserData]);

  const clearAuthenticatedSession = useCallback(() => {
    loadSeqRef.current += 1;
    activeUserIdRef.current = null;
    isLocalSessionRef.current = !isLiveSupabaseConfigured;
    setUser(null);
    setScans([]);
    setConnectedAccounts([]);
    setAccountsLoaded(false);
    setEmailScans([]);
    setEmailScansLoaded(false);
    setLoading(false);
  }, []);

  useEffect(() => {
    let cancelled = false;
    let initialResolved = false;

    const initSession = async () => {
      try {
        if (isLiveSupabaseConfigured) {
          // Clear any leftover local mock session when cloud Supabase is active
          try { localStorage.removeItem("scamshield_session"); } catch {}

          // Handle Supabase password recovery redirect links safely (hash or token_hash)
          try {
            const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ""));
            const queryParams = new URLSearchParams(window.location.search);
            const hashType = hashParams.get("type");
            const accessToken = hashParams.get("access_token");
            const refreshToken = hashParams.get("refresh_token");
            const tokenHash = queryParams.get("token_hash");
            const queryType = queryParams.get("type");

            if (hashType === "recovery" && accessToken && refreshToken) {
              await supabase.auth.setSession({ access_token: accessToken, refresh_token: refreshToken });
              window.history.replaceState({}, document.title, window.location.pathname);
              setAuthMode("reset");
              setShowAuthModal(true);
            } else if (queryType === "recovery" && tokenHash) {
              await supabase.auth.verifyOtp({ token_hash: tokenHash, type: "recovery" });
              window.history.replaceState({}, document.title, window.location.pathname);
              setAuthMode("reset");
              setShowAuthModal(true);
            }
          } catch (recErr) {
            console.warn("[Auth] Recovery link handling failed:", recErr);
          }

          const { session, error } = await getVerifiedCloudSession(supabase);
          if (cancelled) return;
          initialResolved = true;
          if (!error && session?.user) {
            applyAuthenticatedSession(session.user, false);
          } else {
            clearAuthenticatedSession();
          }
          return;
        }

        // Offline/local mode only when Supabase Cloud is not configured
        const { data: localData } = await localMockClient.auth.getSession();
        if (cancelled) return;
        initialResolved = true;
        if (localData?.session?.user) {
          applyAuthenticatedSession(localData.session.user, true);
        } else {
          setLoading(false);
        }
      } catch (err) {
        if (cancelled) return;
        console.warn("[Auth] Session initialization failed:", err);
        initialResolved = true;
        clearAuthenticatedSession();
      }
    };

    void initSession();

    const subscriptions: Array<{ unsubscribe: () => void }> = [];

    const liveSub = supabase.auth.onAuthStateChange((event: string, session: any) => {
      if (cancelled) return;
      // Avoid duplicate loadUserData when getVerifiedCloudSession() already handled INITIAL_SESSION
      if (event === "INITIAL_SESSION" && initialResolved) return;
      if (event === "TOKEN_REFRESHED" && session?.user?.id === activeUserIdRef.current) return;
      if (event === "PASSWORD_RECOVERY") {
        setAuthMode("reset");
        setShowAuthModal(true);
      }

      if (session?.user) {
        initialResolved = true;
        applyAuthenticatedSession(session.user, !isLiveSupabaseConfigured);
      } else if (event === "SIGNED_OUT") {
        clearAuthenticatedSession();
      } else if (!isLocalSessionRef.current) {
        setLoading(false);
      }
    });
    if (liveSub?.data?.subscription) {
      subscriptions.push(liveSub.data.subscription);
    }

    return () => {
      cancelled = true;
      subscriptions.forEach((s) => s.unsubscribe());
    };
  }, [applyAuthenticatedSession, clearAuthenticatedSession]);

  const handleSignOut = async () => {
    try {
      if (isLiveSupabaseConfigured && !isLocalSessionRef.current) {
        await withTimeout(supabase.auth.signOut(), 4000, "Sign out timed out.");
      }
    } catch {
      // always clear local state even if cloud signOut fails
    }
    await localMockClient.auth.signOut();
    clearAuthenticatedSession();
  };

  const handleDeleteScan = async (id: string) => {
    const { error } = await supabase.from("scan_history").delete().eq("id", id);
    if (!error) {
      setScans((prev) => prev.filter((s) => s.id !== id));
    } else {
      alert("Error deleting scan: " + error.message);
    }
  };

  const handleSubmitFeedback = async (scanId: string, feedbackType: "correct" | "false_positive" | "false_negative") => {
    if (!user) return;
    const { error } = await supabase.from("user_feedback").upsert({
      user_id: user.id,
      scan_id: scanId,
      feedback_type: feedbackType
    });
    if (error) throw error;
  };

  const handleUpdatePreferences = async (newPrefs: Partial<UserPreferences>) => {
    if (!user) return;
    const updated = { ...preferences, ...newPrefs };
    const { error } = await supabase
      .from("user_preferences")
      .upsert({ user_id: user.id, ...updated });

    if (error) throw error;
    setPreferences(updated);
  };

  const handleClearHistory = async () => {
    if (!user) return;
    const { error } = await supabase.from("scan_history").delete().eq("user_id", user.id);
    if (!error) {
      setScans([]);
      alert("All scan history cleared.");
    } else {
      alert("Error clearing history: " + error.message);
    }
  };

  const handleDeleteAccount = async () => {
    if (!user) return;
    try {
      if (isLiveSupabaseConfigured && !isLocalSessionRef.current) {
        await withTimeout<any>(
          supabase.functions.invoke("delete-account-data", { body: { userId: user.id } }),
          AUTH_TIMEOUT_MS,
          "Account deletion request timed out."
        );
      } else {
        await supabase.from("profiles").delete().eq("id", user.id);
      }
    } catch (err) {
      console.warn("Account deletion endpoint unavailable, clearing local session:", err);
    }
    await handleSignOut();
  };

  const getTabLabel = (tab: Tab) => {
    switch (tab) {
      case "overview": return "Security Overview";
      case "website-activity": return "Extension Activity Tracker";
      case "extension-connect": return "Extension & Privacy";
      case "website-inspector": return "Website Safety Inspector";
      case "shadow-evaluation": return "Shadow Model Evaluation";
      case "payment-verification": return "Payment Scam Verification";
      case "email-connections": return "Connected Mailboxes";
      case "email-protection": return "Email Threat Protection";
      case "notifications": return "Alert & Delivery Settings";
      case "analytics": return "Threat Risk Analytics";
      case "insights": return "AI Threat Insights";
      case "history": return "Scan & Incident History";
      case "settings": return "System Settings";
    }
  };

  return (
    <div className="soc-layout">
      {/* Sidebar Navigation */}
      <aside className={`soc-sidebar ${sidebarOpen ? "open" : ""}`}>
        <div className="soc-brand">
          <span className="soc-logo-icon">🛡️</span>
          <div>
            <h1 className="soc-brand-title">ScamShield</h1>
            <p className="soc-brand-subtitle">SOC Command Center</p>
          </div>
        </div>

        <nav className="soc-nav">
          <span className="soc-nav-heading">Threat Operations</span>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "overview" ? "active" : ""}`}
            onClick={() => { setActiveTab("overview"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">📊</span>
            <span>Dashboard Overview</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "website-inspector" ? "active" : ""}`}
            onClick={() => { setActiveTab("website-inspector"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">🌐</span>
            <span>Website Inspector</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "website-activity" ? "active" : ""}`}
            onClick={() => { setActiveTab("website-activity"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">🧭</span>
            <span>Extension Activity Tracker</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "extension-connect" ? "active" : ""}`}
            onClick={() => { setActiveTab("extension-connect"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">🔌</span>
            <span>Extension Connect</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "shadow-evaluation" ? "active" : ""}`}
            onClick={() => { setActiveTab("shadow-evaluation"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">🔬</span>
            <span>Shadow Evaluation</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "payment-verification" ? "active" : ""}`}
            onClick={() => { setActiveTab("payment-verification"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">💳</span>
            <span>Payment Fraud Shield</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "email-connections" ? "active" : ""}`}
            onClick={() => { setActiveTab("email-connections"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">✉️</span>
            <span>Email Accounts</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "email-protection" ? "active" : ""}`}
            onClick={() => { setActiveTab("email-protection"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">🛡️</span>
            <span>Email Protection</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "notifications" ? "active" : ""}`}
            onClick={() => { setActiveTab("notifications"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">🔔</span>
            <span>Alert Notifications</span>
          </button>

          <span className="soc-nav-heading">Intelligence & Logs</span>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "analytics" ? "active" : ""}`}
            onClick={() => { setActiveTab("analytics"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">📈</span>
            <span>Risk Analytics</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "insights" ? "active" : ""}`}
            onClick={() => { setActiveTab("insights"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">🧠</span>
            <span>AI Threat Insights</span>
          </button>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "history" ? "active" : ""}`}
            onClick={() => { setActiveTab("history"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">📜</span>
            <span>Scan History</span>
          </button>

          <span className="soc-nav-heading">System</span>
          <button
            type="button"
            className={`soc-nav-btn ${activeTab === "settings" ? "active" : ""}`}
            onClick={() => { setActiveTab("settings"); setSidebarOpen(false); }}
          >
            <span className="soc-nav-icon">⚙️</span>
            <span>Preferences</span>
          </button>
        </nav>

        <div className="soc-sidebar-footer">
          <div className="soc-env-indicator">
            <span>Environment</span>
            <span style={{ color: isLiveSupabaseConfigured ? "#34d399" : "#38bdf8", display: "flex", alignItems: "center", gap: "6px" }}>
              <span>{isLiveSupabaseConfigured ? "🟢" : "⚡"}</span>
              {isLiveSupabaseConfigured ? "Cloud Active" : "Local Mode"}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Container */}
      <div className="soc-main">
        {/* Top Header */}
        <header className="soc-header">
          <div className="soc-header-left">
            <button
              type="button"
              className="mobile-nav-toggle"
              onClick={() => setSidebarOpen(!sidebarOpen)}
              aria-label="Toggle Navigation"
            >
              ☰
            </button>
            <div className="soc-breadcrumb">
              <span>Threat Ops</span>
              <span>/</span>
              <strong>{getTabLabel(activeTab)}</strong>
            </div>
          </div>

          <div className="soc-search-wrap">
            <span>🔍</span>
            <input
              type="text"
              placeholder="Search threat indicators..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          <div className="soc-header-right">
            <button
              type="button"
              className="btn btn-secondary"
              style={{ padding: "6px 10px", fontSize: "12px" }}
              onClick={() => setTheme((prev) => (prev === "light" ? "dark" : "light"))}
              aria-label={theme === "light" ? "Switch to Dark Mode" : "Switch to Light Mode"}
              title={theme === "light" ? "Switch to Dark Mode" : "Switch to Light Mode"}
            >
              {theme === "light" ? "🌙 Dark" : "☀️ Light"}
            </button>
            {user ? (
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <span className="soc-user-pill">
                  <span>👤</span>
                  <span className="user-email-text">{user.email}</span>
                </span>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ padding: "6px 12px", fontSize: "12px" }}
                  onClick={handleSignOut}
                >
                  Sign Out
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  setAuthMode("signin");
                  setShowAuthModal(true);
                }}
              >
                Sign In / Register
              </button>
            )}
          </div>
        </header>

        {/* Content View */}
        <main className="soc-content">
          {loading ? (
            <div className="card" style={{ textAlign: "center", padding: "64px 20px" }}>
              <span style={{ fontSize: "36px", display: "block", marginBottom: "16px" }}>🛡️</span>
              <p style={{ color: "var(--text-muted)", fontSize: "14px" }}>Synchronizing threat telemetry…</p>
            </div>
          ) : !user ? (
            <div className="card" style={{ textAlign: "center", padding: "64px 24px", maxWidth: "600px", margin: "40px auto" }}>
              <span style={{ fontSize: "48px", filter: "drop-shadow(0 0 15px var(--accent-cyan))" }}>🛡️</span>
              <h2 style={{ fontSize: "22px", fontWeight: "800", color: "#f8fafc", marginTop: "16px" }}>
                ScamShield Command Center
              </h2>
              <p style={{ color: "var(--text-muted)", fontSize: "14px", lineHeight: "1.6", margin: "12px auto 24px auto" }}>
                Authenticate to access real-time fraud defense analytics, connect your mailbox for zero-day phishing detection, and audit suspicious UPI or payment requests.
              </p>
              <div style={{ display: "flex", justifyContent: "center", gap: "12px", flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ padding: "10px 24px" }}
                  onClick={() => {
                    setAuthMode("signin");
                    setShowAuthModal(true);
                  }}
                >
                  Sign In to SOC
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ padding: "10px 24px" }}
                  onClick={() => {
                    setAuthMode("register");
                    setShowAuthModal(true);
                  }}
                >
                  Create Account
                </button>
              </div>
            </div>
          ) : (
            <Suspense
              fallback={
                <div className="card" style={{ textAlign: "center", padding: "48px 20px" }}>
                  <p style={{ color: "var(--text-muted)", fontSize: "14px" }}>Loading dashboard module…</p>
                </div>
              }
            >
              {activeTab === "overview" && (
                <Overview
                  scans={scans}
                  onNavigateHistory={(riskFilter) => {
                    if (riskFilter) setHistoryRiskFilter(riskFilter);
                    setActiveTab("history");
                  }}
                  onOpenScanDetails={(scanId) => {
                    setFocusedScanId(scanId);
                    setActiveTab("history");
                  }}
                  onNavigateShadow={() => setActiveTab("shadow-evaluation")}
                />
              )}
              {activeTab === "website-inspector" && (
                <WebsiteInspector userId={user.id} />
              )}
              {activeTab === "website-activity" && (
                <WebsiteActivity
                  userId={user.id}
                  onNavigateConnect={() => setActiveTab("extension-connect")}
                />
              )}
              {activeTab === "extension-connect" && (
                <ExtensionConnect
                  userId={user.id}
                  onNavigateActivity={() => setActiveTab("website-activity")}
                />
              )}
              {activeTab === "shadow-evaluation" && (
                <ShadowEvaluation userId={user.id} />
              )}
              {activeTab === "payment-verification" && (
                <PaymentVerification userId={user.id} />
              )}
              {activeTab === "email-connections" && (
                <EmailConnections
                  userId={user.id}
                  onRefreshScans={() => {
                    setEmailScansLoaded(false);
                    loadUserData(user.id);
                  }}
                  cachedAccounts={connectedAccounts}
                  accountsLoaded={accountsLoaded}
                  onAccountsUpdated={(accs) => {
                    setConnectedAccounts(accs);
                    setAccountsLoaded(true);
                  }}
                />
              )}
              {activeTab === "email-protection" && (
                <EmailProtection
                  userId={user.id}
                  cachedScans={emailScans}
                  scansLoaded={emailScansLoaded}
                  connectedAccounts={connectedAccounts}
                  selectedProvider={selectedEmailProvider}
                  onSelectProvider={setSelectedEmailProvider}
                  onNavigateConnections={() => setActiveTab("email-connections")}
                  onScansUpdated={(s) => {
                    setEmailScans(s);
                    setEmailScansLoaded(true);
                  }}
                />
              )}
              {activeTab === "notifications" && (
                <NotificationSettings userId={user.id} />
              )}
              {activeTab === "analytics" && (
                <RiskAnalytics
                  scans={scans}
                  onOpenScanDetails={(scanId) => {
                    setFocusedScanId(scanId);
                    setActiveTab("history");
                  }}
                />
              )}
              {activeTab === "insights" && <AiInsights scans={scans} />}
              {activeTab === "history" && (
                <ScanHistory
                  scans={scans}
                  onDeleteScan={handleDeleteScan}
                  onSubmitFeedback={handleSubmitFeedback}
                  initialSelectedScanId={focusedScanId}
                  onClearInitialSelectedScan={() => setFocusedScanId(null)}
                  initialRiskFilter={historyRiskFilter}
                  onClearInitialRiskFilter={() => setHistoryRiskFilter(null)}
                  onNavigateOverview={() => setActiveTab("overview")}
                />
              )}
              {activeTab === "settings" && (
                <ProfileSettings
                  userEmail={user.email || ""}
                  scans={scans}
                  preferences={preferences}
                  theme={theme}
                  onThemeChange={setTheme}
                  onUpdatePreferences={handleUpdatePreferences}
                  onClearHistory={handleClearHistory}
                  onDeleteAccount={handleDeleteAccount}
                  onSignOut={handleSignOut}
                />
              )}
            </Suspense>
          )}
        </main>
      </div>

      {/* Auth Modal */}
      <AuthModal
        open={showAuthModal}
        initialMode={authMode}
        onClose={() => setShowAuthModal(false)}
        onAuthenticated={applyAuthenticatedSession}
      />
    </div>
  );
};
