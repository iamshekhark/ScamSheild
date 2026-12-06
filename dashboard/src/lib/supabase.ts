import { createClient } from "@supabase/supabase-js";

const envUrl = import.meta.env.VITE_SUPABASE_URL;
const envKey = import.meta.env.VITE_SUPABASE_ANON_KEY;

export const isLiveSupabaseConfigured = Boolean(
  envUrl &&
  !envUrl.includes("your-project") &&
  envKey &&
  envKey !== "your-anon-key"
);
export const AUTH_TIMEOUT_MS = 8000;
export const DATA_TIMEOUT_MS = 8000;
export const EDGE_FUNCTION_TIMEOUT_MS = 45000;

export function fetchWithTimeout(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
  const timeoutMs = urlStr.includes("/functions/v1/") ? EDGE_FUNCTION_TIMEOUT_MS : AUTH_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (init?.signal) {
    if (init.signal.aborted) {
      controller.abort();
    } else {
      init.signal.addEventListener("abort", () => controller.abort(), { once: true });
    }
  }
  return fetch(input, { ...init, signal: controller.signal }).finally(() => clearTimeout(timer));
}

export function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return new Promise<T>((resolve, reject) => {
    timer = setTimeout(() => {
      reject(new Error(message));
    }, ms);
    promise.then(
      (val) => {
        if (timer) clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        if (timer) clearTimeout(timer);
        reject(err);
      }
    );
  });
}

export function isNetworkAuthError(err: any): boolean {
  if (!err) return false;
  const msg = String(err.message || err || "");
  return (
    msg.includes("fetch") ||
    msg.includes("NetworkError") ||
    msg.includes("Failed to fetch") ||
    msg.includes("timed out") ||
    msg.includes("AbortError") ||
    err.status === 0 ||
    err.status === 502 ||
    err.status === 503 ||
    err.status === 504
  );
}

const MAIL_SERVICE_URL = import.meta.env.VITE_MAIL_SERVICE_URL || "http://localhost:8787";

export interface ScanRecord {
  id: string;
  user_id: string;
  scan_type: "url" | "text" | "email" | "message" | "screenshot";
  submitted_content: string;
  normalized_domain?: string | null;
  risk_score: number;
  risk_level: "low" | "medium" | "high" | "critical";
  detection_method: "rules" | "ai" | "hybrid";
  explanation?: string | null;
  indicators: Array<{
    indicator_type: string;
    description: string;
    severity: "low" | "medium" | "high" | "critical";
  }>;
  recommended_actions: string[];
  created_at: string;
}

export interface UserPreferences {
  save_scan_history: boolean;
  allow_ai_analysis: boolean;
  allow_anonymous_telemetry: boolean;
}

export interface ConnectedEmailAccount {
  id: string;
  user_id: string;
  provider: "gmail" | "outlook";
  provider_account_id: string;
  email_address: string;
  connection_status: "connected" | "expired" | "revoked" | "error";
  granted_scopes: string[];
  monitoring_enabled: boolean;
  last_successful_sync_at?: string | null;
  last_error_code?: string | null;
  created_at: string;
  updated_at: string;
}

export interface EmailScanResult {
  id: string;
  user_id: string;
  connected_account_id?: string | null;
  batch_id?: string | null;
  provider_message_id: string;
  normalized_message_fingerprint: string;
  sender_address: string;
  subject_redacted: string;
  risk_score: number;
  risk_level: "low" | "medium" | "high" | "critical";
  detection_method: "rules" | "ai" | "hybrid";
  model_confidence?: number | null;
  confidence_level?: "high" | "medium" | "low" | "unavailable" | null;
  scan_status?: "pending" | "completed" | "failed";
  scan_error?: string | null;
  indicators: Array<{
    indicator_type: string;
    description: string;
    severity: "low" | "medium" | "high" | "critical";
  }>;
  explanation?: string | null;
  recommended_actions: string[];
  scanned_at: string;
  created_at: string;
}

export interface EmailScanBatch {
  id: string;
  user_id: string;
  connected_account_id: string;
  provider: "gmail" | "outlook";
  mailbox_email: string;
  batch_number: number;
  batch_size: number;
  total_messages: number;
  processed_count: number;
  success_count: number;
  failed_count: number;
  threats_detected: number;
  avg_model_confidence?: number | null;
  status: "pending" | "processing" | "completed" | "completed_with_errors" | "failed";
  error_summary?: string | null;
  message_ids?: string[];
  started_at: string;
  completed_at?: string | null;
  created_at: string;
}

export interface NotificationPreferences {
  id?: string;
  user_id: string;
  recipient_email?: string;
  recipient_verified: boolean;
  suspicious_email_alerts: boolean;
  critical_risk_alerts: boolean;
  account_security_alerts: boolean;
  connection_status_alerts: boolean;
  weekly_summary: boolean;
  updated_at: string;
}

export interface NotificationDeliveryLog {
  id: string;
  user_id: string;
  notification_type: string;
  deduplication_key: string;
  provider_message_id?: string;
  delivery_status: "pending" | "delivered" | "failed" | "suppressed";
  attempt_count: number;
  last_error_code?: string | null;
  created_at: string;
  sent_at?: string | null;
}

export interface PaymentScanRecord {
  id: string;
  user_id: string;
  input_type: "upi_id" | "payment_url" | "qr_code" | "message" | "screenshot" | "utr";
  normalized_payee?: string | null;
  payment_domain?: string | null;
  risk_score: number;
  risk_level: "safe" | "low" | "medium" | "high" | "critical";
  detection_method: "rules" | "ai" | "hybrid";
  indicators: Array<{
    evidence_type: string;
    description: string;
    source?: string;
    confidence?: number;
  }>;
  explanation: string;
  recommended_actions: string[];
  reputation_source?: string | null;
  checked_at?: string;
  payment_status: "unverified" | "pending" | "successful" | "failed" | "cancelled" | "refunded" | "unknown";
  created_at: string;
}

// In-browser mock engine that activates only when Supabase cloud is not configured
export class LocalMockClient {
  private authListeners: Array<(event: string, session: any) => void> = [];

  private getStoredSession() {
    try {
      const raw = localStorage.getItem("scamshield_session");
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.expires_at && Date.now() > parsed.expires_at) {
        localStorage.removeItem("scamshield_session");
        return null;
      }
      return parsed;
    } catch {
      localStorage.removeItem("scamshield_session");
      return null;
    }
  }

  private setStoredSession(session: any) {
    if (session) {
      localStorage.setItem("scamshield_session", JSON.stringify(session));
    } else {
      localStorage.removeItem("scamshield_session");
    }
    this.authListeners.forEach((fn) => fn(session ? "SIGNED_IN" : "SIGNED_OUT", session));
  }

  private getStoredScans(): ScanRecord[] {
    try {
      const raw = localStorage.getItem("scamshield_scans");
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      const real = parsed.filter(
        (s: any) => s && s.user_id !== "demo-user" && !["scan-001", "scan-002", "scan-003", "scan-004"].includes(s.id)
      );
      if (real.length !== parsed.length) {
        localStorage.setItem("scamshield_scans", JSON.stringify(real));
      }
      return real;
    } catch {
      return [];
    }
  }

  private setStoredScans(scans: ScanRecord[]) {
    localStorage.setItem("scamshield_scans", JSON.stringify(scans));
  }

  private getStoredAccounts(): Array<{ id: string; email: string; password?: string; full_name?: string }> {
    const raw = localStorage.getItem("scamshield_accounts");
    return raw ? JSON.parse(raw) : [];
  }

  private setStoredAccounts(accounts: Array<{ id: string; email: string; password?: string; full_name?: string }>) {
    localStorage.setItem("scamshield_accounts", JSON.stringify(accounts));
  }

  public auth = {
    getSession: async () => {
      const session = this.getStoredSession();
      return { data: { session }, error: null };
    },

    signInWithPassword: async ({ email, password }: { email: string; password?: string }) => {
      const cleanEmail = (email || "").toLowerCase().trim();
      if (!cleanEmail || !password) {
        return {
          data: { user: null, session: null },
          error: new Error("Email and password are required.")
        };
      }
      const accounts = this.getStoredAccounts();
      let account = accounts.find((a) => a.email === cleanEmail);

      // If no account exists yet, register the first account with this password
      if (!account) {
        if (accounts.length === 0) {
          account = {
            id: "usr_" + Math.random().toString(36).slice(2, 9),
            email: cleanEmail,
            password,
            full_name: cleanEmail.split("@")[0]
          };
          accounts.push(account);
          this.setStoredAccounts(accounts);
        } else {
          return {
            data: { user: null, session: null },
            error: new Error("No account found for this email. Click 'Need an account? Register' below.")
          };
        }
      }

      // Verify password strictly
      if (account.password !== undefined && account.password !== password) {
        return {
          data: { user: null, session: null },
          error: new Error("Incorrect password. Please verify and try again.")
        };
      }

      const user = {
        id: account.id,
        email: account.email,
        user_metadata: { full_name: account.full_name || account.email.split("@")[0] }
      };
      const session = {
        access_token: "mock_jwt_" + Date.now(),
        user,
        expires_at: Date.now() + 86400000
      };
      this.setStoredSession(session);
      return { data: { user, session }, error: null };
    },

    signUp: async ({ email, password }: { email: string; password?: string }) => {
      const cleanEmail = (email || "").toLowerCase().trim();
      if (!cleanEmail) {
        return { data: { user: null, session: null }, error: new Error("Please enter a valid email address.") };
      }
      if (!password || password.length < 6) {
        return { data: { user: null, session: null }, error: new Error("Password must be at least 6 characters.") };
      }

      const accounts = this.getStoredAccounts();
      const existing = accounts.find((a) => a.email === cleanEmail);

      if (existing) {
        if (existing.password && existing.password !== password) {
          return {
            data: { user: null, session: null },
            error: new Error("An account already exists with this email. Please enter the correct password to sign in.")
          };
        }
        return this.auth.signInWithPassword({ email, password });
      }

      const newAccount = {
        id: "usr_" + Math.random().toString(36).slice(2, 9),
        email: cleanEmail,
        password: password,
        full_name: cleanEmail.split("@")[0]
      };
      accounts.push(newAccount);
      this.setStoredAccounts(accounts);

      const user = {
        id: newAccount.id,
        email: newAccount.email,
        user_metadata: { full_name: newAccount.full_name }
      };
      const session = {
        access_token: "mock_jwt_" + Date.now(),
        user,
        expires_at: Date.now() + 86400000
      };
      this.setStoredSession(session);

      // In local mode, welcome notification is logged; in live mode, Supabase Auth handles welcome
      console.info(`[Auth] Welcome email queued for ${cleanEmail}`);

      return { data: { user, session }, error: null };
    },

    resetPasswordForEmail: async (email: string) => {
      const cleanEmail = (email || "").toLowerCase().trim();
      if (!cleanEmail) {
        return { data: null, error: new Error("Please enter your email address.") };
      }
      const accounts = this.getStoredAccounts();
      let account = accounts.find((a) => a.email === cleanEmail);
      if (!account) {
        // Auto-provision local record so user can test password reset with any email address
        account = {
          id: "usr_" + Math.random().toString(36).slice(2, 9),
          email: cleanEmail,
          password: "InitialPassword123!",
          full_name: cleanEmail.split("@")[0]
        };
        accounts.push(account);
        this.setStoredAccounts(accounts);
      }

      try {
        const mailRes = await fetch(`${MAIL_SERVICE_URL}/verification/request`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: cleanEmail,
            purpose: "password_reset"
          })
        });
        const mailData = await mailRes.json().catch(() => ({}));
        if (!mailRes.ok || !mailData.success) {
          return {
            data: null,
            error: new Error(mailData.error || mailData.message || "Failed to dispatch password reset email.")
          };
        }

        return {
          data: {
            emailDispatched: true,
            message: mailData.message || "A password reset verification code has been dispatched to your email."
          },
          error: null
        };
      } catch (e: any) {
        return {
          data: null,
          error: new Error(e?.message || "Mail service is unreachable. Ensure mail service is running on port 8787.")
        };
      }
    },

    updatePasswordWithCode: async ({ email, code, newPassword }: { email: string; code?: string; newPassword: string }) => {
      const cleanEmail = (email || "").toLowerCase().trim();
      if (!cleanEmail) {
        return { data: null, error: new Error("Please enter your email address.") };
      }
      if (!newPassword || newPassword.length < 6) {
        return { data: null, error: new Error("New password must be at least 6 characters.") };
      }
      if (!code || !/^\d{6,8}$/.test(code.trim())) {
        return { data: null, error: new Error("Please enter a valid 6 to 8 digit verification code from your email.") };
      }

      // Verify OTP code with mail service before updating password
      try {
        const verifyRes = await fetch(`${MAIL_SERVICE_URL}/verification/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: cleanEmail,
            code: code.trim(),
            purpose: "password_reset"
          })
        });
        const verifyData = await verifyRes.json().catch(() => ({}));
        if (!verifyRes.ok || !verifyData.verified) {
          return {
            data: null,
            error: new Error(verifyData.error || verifyData.message || "Invalid or expired verification code.")
          };
        }
      } catch (e: any) {
        return {
          data: null,
          error: new Error(e?.message || "Unable to verify code with mail service.")
        };
      }

      const accounts = this.getStoredAccounts();
      const accountIndex = accounts.findIndex((a) => a.email === cleanEmail);
      if (accountIndex === -1) {
        return { data: null, error: new Error("Account not found.") };
      }

      // Update password
      accounts[accountIndex].password = newPassword;
      this.setStoredAccounts(accounts);

      // Auto sign-in the user
      const user = {
        id: accounts[accountIndex].id,
        email: accounts[accountIndex].email,
        user_metadata: { full_name: accounts[accountIndex].full_name || accounts[accountIndex].email.split("@")[0] }
      };
      const session = {
        access_token: "mock_jwt_" + Date.now(),
        user,
        expires_at: Date.now() + 86400000
      };
      this.setStoredSession(session);

      return { data: { user, session }, error: null };
    },

    updateUser: async ({ password }: { password?: string }) => {
      const current = this.getStoredSession();
      if (!current?.user?.email) {
        return { data: null, error: new Error("No active session.") };
      }
      if (!password || password.length < 6) {
        return { data: null, error: new Error("Password must be at least 6 characters.") };
      }
      const accounts = this.getStoredAccounts();
      const account = accounts.find((a) => a.email === current.user.email);
      if (account) {
        account.password = password;
        this.setStoredAccounts(accounts);
      }
      return { data: { user: current.user }, error: null };
    },

    signInWithOtp: async ({ email, options }: { email: string; options?: { shouldCreateUser?: boolean } }) => {
      const cleanEmail = (email || "").toLowerCase().trim();
      if (!cleanEmail) return { data: null, error: new Error("Email is required.") };
      const accounts = this.getStoredAccounts();
      const account = accounts.find((a) => a.email === cleanEmail);
      if (!account && options?.shouldCreateUser === false) {
        return { data: null, error: new Error("Signups not allowed for otp") };
      }
      return { data: { user: null, session: null }, error: null };
    },

    verifyOtp: async ({ email, token }: { email: string; token: string; type?: string }) => {
      const cleanEmail = (email || "").toLowerCase().trim();
      if (!cleanEmail || !/^\d{6,8}$/.test((token || "").trim())) {
        return { data: { user: null, session: null }, error: new Error("Invalid or expired token.") };
      }
      const accounts = this.getStoredAccounts();
      const account = accounts.find((a) => a.email === cleanEmail);
      if (!account) {
        return { data: { user: null, session: null }, error: new Error("Invalid or expired token.") };
      }
      const user = {
        id: account.id,
        email: account.email,
        user_metadata: { full_name: account.full_name || account.email.split("@")[0] }
      };
      const session = {
        access_token: "mock_jwt_" + Date.now(),
        user,
        expires_at: Date.now() + 86400000
      };
      this.setStoredSession(session);
      return { data: { user, session }, error: null };
    },

    signOut: async () => {
      this.setStoredSession(null);
      return { error: null };
    },

    onAuthStateChange: (callback: (event: string, session: any) => void) => {
      this.authListeners.push(callback);
      return {
        data: {
          subscription: {
            unsubscribe: () => {
              this.authListeners = this.authListeners.filter((fn) => fn !== callback);
            }
          }
        }
      };
    }
  };

  private getStoredEmailAccounts(): ConnectedEmailAccount[] {
    const raw = localStorage.getItem("scamshield_email_accounts");
    if (!raw) {
      const initial: ConnectedEmailAccount[] = [];
      localStorage.setItem("scamshield_email_accounts", JSON.stringify(initial));
      return initial;
    }
    const parsed = JSON.parse(raw);
    const session = this.getStoredSession();
    const currentUserId = session?.user?.id;
    let modified = false;
    parsed.forEach((a: any) => {
      if (a.id !== "acc-gmail-01") {
        if ((!a.user_id || a.user_id === "demo-user") && currentUserId) {
          a.user_id = currentUserId;
          modified = true;
        }
      }
    });
    if (modified) {
      localStorage.setItem("scamshield_email_accounts", JSON.stringify(parsed));
    }
    return parsed.filter((a: any) => a.id !== "acc-gmail-01");
  }

  private setStoredEmailAccounts(accs: ConnectedEmailAccount[]) {
    localStorage.setItem("scamshield_email_accounts", JSON.stringify(accs));
  }

  private getStoredEmailScans(): EmailScanResult[] {
    try {
      const raw = localStorage.getItem("scamshield_email_scans");
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      // Never return legacy hardcoded demo emails
      const real = parsed.filter(
        (s: any) =>
          s &&
          s.connected_account_id !== "acc-gmail-01" &&
          s.user_id !== "demo-user" &&
          !["escan-001", "escan-002", "escan-003"].includes(s.id)
      );
      if (real.length !== parsed.length) {
        localStorage.setItem("scamshield_email_scans", JSON.stringify(real));
      }
      return real;
    } catch {
      return [];
    }
  }

  private setStoredEmailScans(scans: EmailScanResult[]) {
    localStorage.setItem("scamshield_email_scans", JSON.stringify(scans));
  }

  private getStoredNotifLogs(): NotificationDeliveryLog[] {
    try {
      const raw = localStorage.getItem("scamshield_notif_logs");
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      const real = parsed.filter((l: any) => l && l.user_id !== "demo-user" && l.id !== "nlog-001");
      if (real.length !== parsed.length) {
        localStorage.setItem("scamshield_notif_logs", JSON.stringify(real));
      }
      return real;
    } catch {
      return [];
    }
  }

  public functions = {
    invoke: async (name: string, { body }: { body?: any } = {}) => {
      // Local implementation of server functions for immediate in-browser execution
      if (name === "request-email-verification" || name === "resend-email-verification") {
        const email = (body?.email || "").toLowerCase().trim();
        const purpose = body?.purpose || "recipient_verification";
        const userId = body?.userId || "demo-user";

        try {
          const mailRes = await fetch(`${MAIL_SERVICE_URL}/verification/request`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, purpose, userId })
          });
          const mailData = await mailRes.json().catch(() => ({}));
          if (!mailRes.ok || !mailData.success) {
            return {
              data: null,
              error: new Error(mailData.error || mailData.message || "Failed to dispatch verification email.")
            };
          }

          return {
            data: {
              success: true,
              resendAfterSeconds: mailData.resendAfterSeconds || 60,
              expiresInMinutes: mailData.expiresInMinutes || 5,
              emailDispatched: true,
              message: mailData.message || `A verification code has been dispatched to ${email}.`
            },
            error: null
          };
        } catch (e: any) {
          return {
            data: null,
            error: new Error(e.message || "Mail service is unreachable. Ensure the mail service is running on port 8787.")
          };
        }
      }

      if (name === "verify-email-code") {
        const email = (body?.email || "").toLowerCase().trim();
        const code = (body?.code || "").trim();
        const purpose = body?.purpose || "recipient_verification";
        const userId = body?.userId || "demo-user";

        try {
          const mailRes = await fetch(`${MAIL_SERVICE_URL}/verification/verify`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, code, purpose, userId })
          });
          const mailData = await mailRes.json().catch(() => ({}));
          if (!mailRes.ok || !mailData.verified) {
            return {
              data: null,
              error: new Error(mailData.error || mailData.message || "Invalid verification code.")
            };
          }

          return {
            data: {
              success: true,
              verified: true,
              email,
              purpose,
              message: mailData.message || "Email address successfully verified."
            },
            error: null
          };
        } catch (e: any) {
          return {
            data: null,
            error: new Error(e.message || "Mail service is unreachable.")
          };
        }
      }

      if (name === "start-email-oauth") {
        const provider = body?.provider || "gmail";
        const redirectUri = body?.redirectUri || (window.location.origin + window.location.pathname);
        const googleClientId = import.meta.env.VITE_GOOGLE_CLIENT_ID || "";
        const msClientId = import.meta.env.VITE_MICROSOFT_CLIENT_ID || import.meta.env.VITE_AZURE_CLIENT_ID || "";
        const clientId = provider === "gmail" ? googleClientId : msClientId;

        if (!clientId) {
          return {
            data: {
              configured: false,
              provider,
              error: `OAuth credentials for ${provider.toUpperCase()} are not yet configured on the server. Please configure ${provider === "gmail" ? "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET" : "MICROSOFT_CLIENT_ID and MICROSOFT_CLIENT_SECRET"} in Supabase project secrets or environment variables.`
            },
            error: null
          };
        }

        // Generate PKCE code verifier and challenge
        const verifierBytes = new Uint8Array(32);
        crypto.getRandomValues(verifierBytes);
        const codeVerifier = Array.from(verifierBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
        const verifierHash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
        const codeChallenge = btoa(String.fromCharCode(...new Uint8Array(verifierHash)))
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=+$/, "");

        const stateRandom = Array.from(crypto.getRandomValues(new Uint8Array(16))).map((b) => b.toString(16).padStart(2, "0")).join("");
        const state = `${provider}:${Date.now()}:${stateRandom}`;

        // Store transaction in localStorage to validate on callback
        localStorage.setItem(`scamshield_oauth_tx_${state}`, JSON.stringify({
          provider,
          state,
          codeVerifier,
          redirectUri,
          expiresAt: Date.now() + 10 * 60 * 1000
        }));

        let authUrl = "";
        if (provider === "gmail") {
          const scopes = [
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/userinfo.email",
            "openid"
          ].join(" ");
          const params = new URLSearchParams({
            client_id: clientId,
            redirect_uri: redirectUri,
            response_type: "code",
            scope: scopes,
            access_type: "offline",
            prompt: "consent",
            state,
            code_challenge: codeChallenge,
            code_challenge_method: "S256",
            include_granted_scopes: "true"
          });
          authUrl = `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
        } else {
          const scopes = [
            "https://graph.microsoft.com/Mail.Read",
            "offline_access",
            "User.Read",
            "openid",
            "email"
          ].join(" ");
          const params = new URLSearchParams({
            client_id: clientId,
            redirect_uri: redirectUri,
            response_type: "code",
            scope: scopes,
            response_mode: "query",
            state,
            code_challenge: codeChallenge,
            code_challenge_method: "S256",
            prompt: "consent"
          });
          const tenantId = import.meta.env.VITE_MICROSOFT_TENANT_ID || "common";
          authUrl = `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/authorize?${params.toString()}`;
        }

        return {
          data: {
            configured: true,
            authUrl,
            provider,
            state,
            codeVerifier,
            scopesExplanation: provider === "gmail"
              ? "ScamShield requests 'gmail.readonly' to inspect email headers, text, and links for phishing with zero write or delete permissions."
              : "ScamShield requests 'Mail.Read' to inspect incoming Outlook messages for scam patterns with zero write permissions."
          },
          error: null
        };
      }

      if (name === "complete-email-oauth") {
        // In local mock mode, live OAuth exchange cannot proceed without Supabase Edge Functions
        return {
          data: null,
          error: new Error(
            "Live mailbox connection requires Supabase backend configuration. Please configure VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY in dashboard/.env to complete OAuth handshake via Supabase Edge Functions."
          )
        };
      }

      if (name === "disconnect-email-account") {
        const id = body?.accountId;
        const current = this.getStoredEmailAccounts();
        this.setStoredEmailAccounts(current.filter((a) => a.id !== id));
        return { data: { success: true }, error: null };
      }

      if (name === "sync-email-account") {
        return {
          data: null,
          error: new Error(
            "Live mailbox synchronization requires an authenticated Supabase Cloud session and deployed Edge Functions."
          )
        };
      }

      if (name === "send-weekly-security-summary") {
        const logs = this.getStoredNotifLogs();
        const newLog: NotificationDeliveryLog = {
          id: "nlog-" + Math.random().toString(36).slice(2, 8),
          user_id: body?.userId || "demo-user",
          notification_type: "weekly_summary",
          deduplication_key: `weekly_summary_${Date.now()}`,
          delivery_status: "delivered",
          attempt_count: 1,
          created_at: new Date().toISOString(),
          sent_at: new Date().toISOString()
        };
        this.setStoredNotifLogs([newLog, ...logs]);
        return { data: { success: true, dispatched: 1 }, error: null };
      }

      if (name === "verify-payment-risk") {
        const content = body?.content || "";
        const inputType = body?.input_type || "upi_id";
        const lower = content.toLowerCase();

        let riskScore = 0;
        let riskLevel: "safe" | "low" | "medium" | "high" | "critical" = "safe";
        const evidence: any[] = [];
        const actions: string[] = [];

        if (/(?:enter|type|share|input|put|provide)\s+(?:your\s+)?(?:(?:\d+[- ]?digit|secret|4|6)\s+)?(?:upi\s+)?(?:pin|code|password)\s+to\s+(?:receive|claim|accept|credit|get|refund)/i.test(lower) ||
            /(?:enter|type|input|put).*(?:pin|secret\s*code).*(?:receive|claim|get\s*refund|credit|accept)/i.test(lower)) {
          riskScore = 95;
          riskLevel = "critical";
          evidence.push({
            evidence_type: "REVERSE_COLLECT_FRAUD",
            description: "CRITICAL ALERT: Note instructs entering a UPI PIN to receive money. In UPI architecture, entering your PIN ALWAYS debits funds from your bank account!",
            source: "rules_engine",
            confidence: 0.99
          });
          actions.push("DO NOT enter your UPI PIN. In UPI, receiving money NEVER requires entering your PIN.");
        } else if (/\b(anydesk|teamviewer|rustdesk|quicksupport|airdroid|screenshare|screen\s*share)\b/i.test(lower)) {
          riskScore = 88;
          riskLevel = "critical";
          evidence.push({
            evidence_type: "REMOTE_ACCESS_TOOL",
            description: "Coerces victim to install remote desktop software (e.g., AnyDesk/TeamViewer) to hijack banking credentials",
            source: "rules_engine",
            confidence: 0.98
          });
          actions.push("NEVER install remote desktop tools or share your screen on caller request.");
        } else if (/(?:electricity|power|bijli)\s+(?:bill\s+)?(?:will\s+be\s+)?(?:disconnected|cut|shut\s*off|disconnected\s+tonight)/i.test(lower)) {
          riskScore = 75;
          riskLevel = "high";
          evidence.push({
            evidence_type: "UTILITY_EXTORTION",
            description: "Uses immediate electricity disconnection threat to pressure urgent payment",
            source: "rules_engine",
            confidence: 0.92
          });
          actions.push("Verify bill status directly on your official electricity board website.");
        } else if (lower.includes("-refund") || lower.includes("support-desk") || lower.includes("cashback-desk")) {
          riskScore = 82;
          riskLevel = "critical";
          evidence.push({
            evidence_type: "BRAND_IMPERSONATION",
            description: `Payment identifier [${content}] mimics official customer support or refund desk`,
            source: "rules_engine",
            confidence: 0.95
          });
          actions.push("Verify payee credentials directly through your official banking application.");
        } else {
          actions.push("Verify payee identity before confirming the transfer.");
        }

        const newPaymentScan: PaymentScanRecord = {
          id: "pscan-" + Math.random().toString(36).slice(2, 8),
          user_id: body?.userId || "demo-user",
          input_type: inputType,
          normalized_payee: inputType === "upi_id" || inputType === "qr_code" ? content.split("?")[0].replace("upi://pay", "") : null,
          payment_domain: inputType === "payment_url" ? (content.split("/")[2] || content) : null,
          risk_score: riskScore,
          risk_level: riskLevel,
          detection_method: "hybrid",
          indicators: evidence,
          explanation: riskScore > 60
            ? "High-risk payment fraud patterns identified. Critical financial indicators detected."
            : "No known scam patterns detected for this payment identifier.",
          recommended_actions: actions,
          reputation_source: null,
          checked_at: new Date().toISOString(),
          payment_status: "unverified",
          created_at: new Date().toISOString()
        };

        const existing = this.getStoredPaymentScans();
        this.setStoredPaymentScans([newPaymentScan, ...existing]);

        return { data: newPaymentScan, error: null };
      }

      if (name === "get-payment-scan-history") {
        const scans = this.getStoredPaymentScans();
        return { data: { scans, total: scans.length }, error: null };
      }

      if (name === "check-payment-reputation") {
        return {
          data: {
            found: false,
            identifier: body?.identifier,
            reputation: "unknown",
            message: "No known threat intelligence alerts on record."
          },
          error: null
        };
      }

      return { data: { success: true }, error: null };
    }
  };

  private getStoredPaymentScans(): PaymentScanRecord[] {
    try {
      const raw = localStorage.getItem("scamshield_payment_scans");
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      const real = parsed.filter(
        (p: any) => p && p.user_id !== "demo-user" && !["pscan-001", "pscan-002", "pscan-003"].includes(p.id)
      );
      if (real.length !== parsed.length) {
        localStorage.setItem("scamshield_payment_scans", JSON.stringify(real));
      }
      return real;
    } catch {
      return [];
    }
  }

  private setStoredPaymentScans(scans: PaymentScanRecord[]) {
    localStorage.setItem("scamshield_payment_scans", JSON.stringify(scans));
  }

  private setStoredNotifLogs(logs: NotificationDeliveryLog[]) {
    localStorage.setItem("scamshield_notif_logs", JSON.stringify(logs));
  }

  public from = (table: string) => {
    return {
      select: (_cols?: string, _opts?: any) => ({
        eq: (field: string, val: any) => {
          const buildResult = (notNullField?: string) => {
            const runQuery = (limitCount?: number) => {
              let data: any = [];
              if (table === "scan_history") data = this.getStoredScans();
              else if (table === "connected_email_accounts") data = this.getStoredEmailAccounts();
              else if (table === "email_scan_results") data = this.getStoredEmailScans();
              else if (table === "payment_scan_results") data = this.getStoredPaymentScans();
              else if (table === "notification_delivery_log") data = this.getStoredNotifLogs();
              if (field && val !== undefined) {
                data = data.filter((row: any) => row?.[field] === val);
              }
              if (notNullField) {
                data = data.filter((row: any) => row?.[notNullField] !== null && row?.[notNullField] !== undefined);
              }
              if (typeof limitCount === "number") {
                data = data.slice(0, limitCount);
              }
              return Promise.resolve({ data, error: null, count: data.length });
            };
            return {
              order: (_orderField: string, _opts2?: any) => {
                const p: any = runQuery();
                p.limit = (n: number) => runQuery(n);
                return p;
              }
            };
          };
          return {
            ...buildResult(),
            not: (notField: string, _op: string, _cmpVal: any) => buildResult(notField),
            maybeSingle: () => {
            if (table === "user_preferences") {
              const raw = localStorage.getItem("scamshield_prefs");
              const prefs = raw ? JSON.parse(raw) : { save_scan_history: true, allow_ai_analysis: true, allow_anonymous_telemetry: false };
              return Promise.resolve({ data: prefs, error: null });
            }
            if (table === "notification_preferences") {
              const raw = localStorage.getItem("scamshield_notif_prefs");
              const prefs = raw ? JSON.parse(raw) : {
                user_id: val,
                recipient_email: "",
                recipient_verified: false,
                suspicious_email_alerts: true,
                critical_risk_alerts: true,
                account_security_alerts: true,
                connection_status_alerts: true,
                weekly_summary: true,
                updated_at: new Date().toISOString()
              };
              return Promise.resolve({ data: prefs, error: null });
            }
            return Promise.resolve({ data: null, error: null });
          }
          };
        },
        order: (_orderField: string, _opts2?: any) => {
          let data: any = [];
          if (table === "connected_email_accounts") data = this.getStoredEmailAccounts();
          else if (table === "email_scan_results") data = this.getStoredEmailScans();
          else if (table === "payment_scan_results") data = this.getStoredPaymentScans();
          else if (table === "notification_delivery_log") data = this.getStoredNotifLogs();
          return Promise.resolve({ data, error: null, count: data.length });
        }
      }),

      delete: () => ({
        eq: (field: string, val: any) => {
          if (table === "scan_history") {
            const current = this.getStoredScans();
            if (field === "id") this.setStoredScans(current.filter((s) => s.id !== val));
            else if (field === "user_id") this.setStoredScans([]);
          } else if (table === "connected_email_accounts") {
            const current = this.getStoredEmailAccounts();
            if (field === "id") this.setStoredEmailAccounts(current.filter((a) => a.id !== val));
          } else if (table === "email_scan_results") {
            const current = this.getStoredEmailScans();
            if (field === "id") this.setStoredEmailScans(current.filter((s) => s.id !== val));
          } else if (table === "payment_scan_results") {
            const current = this.getStoredPaymentScans();
            if (field === "id") this.setStoredPaymentScans(current.filter((s) => s.id !== val));
            else if (field === "user_id") this.setStoredPaymentScans([]);
          }
          return Promise.resolve({ error: null });
        }
      }),

      upsert: (payload: any) => {
        if (table === "user_preferences") {
          localStorage.setItem("scamshield_prefs", JSON.stringify(payload));
        } else if (table === "notification_preferences") {
          localStorage.setItem("scamshield_notif_prefs", JSON.stringify(payload));
        } else if (table === "connected_email_accounts") {
          const current = this.getStoredEmailAccounts();
          const idx = current.findIndex((a) => a.id === payload.id);
          if (idx >= 0) current[idx] = { ...current[idx], ...payload };
          else current.push(payload);
          this.setStoredEmailAccounts(current);
        } else if (table === "email_scan_results") {
          const current = this.getStoredEmailScans();
          const newScan: EmailScanResult = {
            id: payload.id || "escan-" + Math.random().toString(36).slice(2, 8),
            created_at: new Date().toISOString(),
            scanned_at: new Date().toISOString(),
            ...payload
          };
          this.setStoredEmailScans([newScan, ...current]);
          return Promise.resolve({ data: newScan, error: null });
        }
        return Promise.resolve({ data: payload, error: null });
      },

      insert: (payload: any) => {
        if (table === "scan_history") {
          const current = this.getStoredScans();
          const newScan: ScanRecord = {
            id: "scan-" + Math.random().toString(36).slice(2, 8),
            created_at: new Date().toISOString(),
            ...payload
          };
          this.setStoredScans([newScan, ...current]);
          return Promise.resolve({ data: newScan, error: null });
        }
        if (table === "email_scan_results") {
          const current = this.getStoredEmailScans();
          const newScan: EmailScanResult = {
            id: "escan-" + Math.random().toString(36).slice(2, 8),
            created_at: new Date().toISOString(),
            scanned_at: new Date().toISOString(),
            ...payload
          };
          this.setStoredEmailScans([newScan, ...current]);
          return Promise.resolve({ data: newScan, error: null });
        }
        if (table === "payment_scan_results") {
          const current = this.getStoredPaymentScans();
          const newScan: PaymentScanRecord = {
            id: payload.id || "pscan-" + Math.random().toString(36).slice(2, 8),
            created_at: new Date().toISOString(),
            ...payload
          };
          this.setStoredPaymentScans([newScan, ...current]);
          return Promise.resolve({ data: newScan, error: null });
        }
        return Promise.resolve({ data: payload, error: null });
      }
    };
  };
}

// Export real client if configured, otherwise smart in-browser client
export const localMockClient = new LocalMockClient() as any;

export const supabase = isLiveSupabaseConfigured
  ? createClient(envUrl!, envKey!, {
      global: { fetch: fetchWithTimeout },
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: false
      }
    })
  : localMockClient;

let inFlightSessionCheck: Promise<{ session: any; error: Error | null }> | null = null;

/**
 * Single-flight cloud session verifier.
 * Deduplicates concurrent getSession() calls to prevent Navigator LockManager contention,
 * refreshes near-expiry tokens once, and never treats local mock sessions as cloud sessions.
 */
export async function getVerifiedCloudSession(client: any = supabase): Promise<{ session: any; error: Error | null }> {
  if (!isLiveSupabaseConfigured && client === supabase) {
    return { session: null, error: new Error("Live Supabase Cloud is not configured.") };
  }

  const runCheck = async (): Promise<{ session: any; error: Error | null }> => {
    try {
      const { data, error } = await withTimeout<any>(
        client.auth.getSession(),
        AUTH_TIMEOUT_MS,
        "Session verification timed out. Supabase Auth did not respond in time."
      );
      if (error) {
        return { session: null, error: new Error(error.message || "Session verification failed.") };
      }

      let session = data?.session ?? null;
      if (!session?.access_token) {
        return { session: null, error: null };
      }

      // Refresh if expired or within 30 seconds of expiry
      const nowSec = Math.floor(Date.now() / 1000);
      if (session.expires_at && session.expires_at <= nowSec + 30 && typeof client.auth.refreshSession === "function") {
        const refreshRes = await withTimeout<any>(
          client.auth.refreshSession(),
          AUTH_TIMEOUT_MS,
          "Session refresh timed out. Please sign in again."
        );
        if (refreshRes?.error || !refreshRes?.data?.session?.access_token) {
          return {
            session: null,
            error: new Error(refreshRes?.error?.message || "Your session has expired. Please sign in again.")
          };
        }
        session = refreshRes.data.session;
      }

      return { session, error: null };
    } catch (err: any) {
      return {
        session: null,
        error: err instanceof Error ? err : new Error(String(err || "Session verification failed."))
      };
    }
  };

  if (client !== supabase) {
    return runCheck();
  }

  if (!inFlightSessionCheck) {
    inFlightSessionCheck = runCheck().finally(() => {
      inFlightSessionCheck = null;
    });
  }
  return inFlightSessionCheck;
}

export type EdgeFunctionErrorCode =
  | "AUTH_REQUIRED"
  | "INVALID_REQUEST"
  | "FUNCTION_NOT_DEPLOYED"
  | "FUNCTION_TIMEOUT"
  | "CORS_ERROR"
  | "INVALID_JWT"
  | "OAUTH_NOT_CONFIGURED"
  | "OAUTH_REDIRECT_MISMATCH"
  | "OAUTH_TOKEN_EXCHANGE_FAILED"
  | "DATABASE_ERROR"
  | "RLS_ACCESS_DENIED"
  | "EXTENSION_NOT_PAIRED"
  | "EXTENSION_REVOKED"
  | "SYNC_DISABLED"
  | "NETWORK_UNAVAILABLE"
  | "INTERNAL_ERROR";

export interface StructuredEdgeError {
  code: EdgeFunctionErrorCode;
  message: string;
  retryable: boolean;
  status?: number;
}

export async function classifyEdgeFunctionError(
  err: any,
  functionName: string
): Promise<StructuredEdgeError> {
  if (!err) {
    return {
      code: "INTERNAL_ERROR",
      message: `Unexpected error calling '${functionName}'.`,
      retryable: true,
    };
  }

  let status: number | undefined = typeof err.status === "number" ? err.status : undefined;
  let serverCode: string | undefined = err.error_code;
  let serverMsg = "";

  const ctx = err.context;
  if (ctx && typeof ctx.status === "number") {
    status = ctx.status;
  }
  if (ctx && typeof ctx.json === "function") {
    try {
      const payload = await ctx.clone().json();
      if (payload?.error_code) serverCode = String(payload.error_code);
      if (payload?.error) serverMsg = String(payload.error);
    } catch {
      // ignore non-JSON body
    }
  }

  const rawMsg = String(serverMsg || err.message || err || "");

  if (serverCode === "AUTH_REQUIRED" || status === 401) {
    const isJwt = /jwt|token/i.test(rawMsg);
    return {
      code: isJwt ? "INVALID_JWT" : "AUTH_REQUIRED",
      message: isJwt
        ? "Your session token is invalid or expired. Please sign in again."
        : "Authentication is required. Please sign in and retry.",
      retryable: false,
      status: 401,
    };
  }
  if (serverCode === "EXTENSION_REVOKED" || serverCode === "DEVICE_REVOKED") {
    return {
      code: "EXTENSION_REVOKED",
      message: "This extension device has been revoked. Generate a new pairing code to reconnect.",
      retryable: false,
      status: 401,
    };
  }
  if (serverCode === "EXTENSION_NOT_PAIRED") {
    return {
      code: "EXTENSION_NOT_PAIRED",
      message: "No paired extension device found. Pair your extension first.",
      retryable: false,
      status: 401,
    };
  }
  if (serverCode === "SYNC_DISABLED") {
    return {
      code: "SYNC_DISABLED",
      message: "Website history sync is currently disabled in your privacy settings.",
      retryable: false,
      status: 200,
    };
  }
  if (status === 403 || /rls|row-level security|permission denied/i.test(rawMsg)) {
    return {
      code: "RLS_ACCESS_DENIED",
      message: "Access denied by security policy for this resource.",
      retryable: false,
      status: 403,
    };
  }
  if (status === 404 || /not found|404/i.test(rawMsg)) {
    return {
      code: "FUNCTION_NOT_DEPLOYED",
      message: `Backend service '${functionName}' is not deployed on the connected Supabase project yet.`,
      retryable: false,
      status: 404,
    };
  }
  if (status === 400) {
    return {
      code: "INVALID_REQUEST",
      message: rawMsg || "The request parameters were invalid.",
      retryable: false,
      status: 400,
    };
  }
  if (/timed out|AbortError/i.test(rawMsg)) {
    return {
      code: "FUNCTION_TIMEOUT",
      message: `Request to '${functionName}' timed out. Please try again.`,
      retryable: true,
    };
  }
  if (/Failed to send a request to the Edge Function|FunctionsFetchError|Failed to fetch|NetworkError/i.test(rawMsg)) {
    return {
      code: "NETWORK_UNAVAILABLE",
      message: `Unable to reach '${functionName}'. Verify that the Edge Function is deployed, CORS allows ${typeof window !== "undefined" ? window.location.origin : "this origin"}, and your network is online.`,
      retryable: true,
    };
  }
  if (serverCode === "DATABASE_ERROR") {
    return {
      code: "DATABASE_ERROR",
      message: "A database operation failed while processing your request.",
      retryable: true,
      status: status || 500,
    };
  }

  return {
    code: (serverCode as EdgeFunctionErrorCode) || "INTERNAL_ERROR",
    message: rawMsg.slice(0, 240) || `Edge Function '${functionName}' returned an error.`,
    retryable: true,
    status,
  };
}

export async function invokeEdgeFunction<T = any>(
  functionName: string,
  body: Record<string, unknown>,
  options: { requireAuth?: boolean; timeoutMs?: number } = {}
): Promise<{ data: T | null; error: StructuredEdgeError | null }> {
  const { requireAuth = true, timeoutMs = EDGE_FUNCTION_TIMEOUT_MS } = options;

  const headers: Record<string, string> = {};
  if (requireAuth && isLiveSupabaseConfigured) {
    const { session, error: sessionErr } = await getVerifiedCloudSession(supabase);
    if (sessionErr) {
      return {
        data: null,
        error: {
          code: isNetworkAuthError(sessionErr) ? "NETWORK_UNAVAILABLE" : "INVALID_JWT",
          message: sessionErr.message,
          retryable: isNetworkAuthError(sessionErr),
        },
      };
    }
    if (!session?.access_token) {
      return {
        data: null,
        error: {
          code: "AUTH_REQUIRED",
          message: "Please sign in with your cloud account to continue.",
          retryable: false,
          status: 401,
        },
      };
    }
    headers.Authorization = `Bearer ${session.access_token}`;
  }

  try {
    const res = await withTimeout<any>(
      supabase.functions.invoke(functionName, { body, headers }),
      timeoutMs,
      `Request to '${functionName}' timed out.`
    );

    if (res?.error) {
      return { data: null, error: await classifyEdgeFunctionError(res.error, functionName) };
    }
    if (res?.data && typeof res.data === "object" && res.data.ok === false && res.data.error) {
      return {
        data: null,
        error: await classifyEdgeFunctionError(
          { message: res.data.error, error_code: res.data.error_code, status: 400 },
          functionName
        ),
      };
    }
    return { data: (res?.data ?? null) as T | null, error: null };
  } catch (err) {
    return { data: null, error: await classifyEdgeFunctionError(err, functionName) };
  }
}
