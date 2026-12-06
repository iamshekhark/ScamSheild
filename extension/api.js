// ScamShield Extension API Service Layer
// Bridges between Extension UI, Offline Rules Engine, and Supabase Edge Functions

function getEngine() {
  if (typeof ScamEngine !== "undefined") return ScamEngine;
  if (typeof require === "function") return require("./rules");
  return null;
}

function getStorage() {
  if (typeof ScamStorage !== "undefined") return ScamStorage;
  if (typeof require === "function") return require("./storage");
  return null;
}

function getAuth() {
  if (typeof ScamAuth !== "undefined") return ScamAuth;
  if (typeof require === "function") return require("./auth");
  return null;
}

const ScamApi = {
  functionsBaseUrl: "https://twrdubnndhgbqlaeeabl.supabase.co/functions/v1",

  init(functionsUrl) {
    if (functionsUrl) this.functionsBaseUrl = functionsUrl.replace(/\/$/, "");
  },

  async fetchWithRetry(url, fetchOptions = {}, maxAttempts = 3, timeoutMs = 8000) {
    let lastError = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetch(url, { ...fetchOptions, signal: controller.signal });
        clearTimeout(timer);
        if (res.ok) return res;
        // Never retry client/auth errors (400, 401, 403, 404)
        if (res.status >= 400 && res.status < 500 && res.status !== 429) {
          return res;
        }
        lastError = new Error(`HTTP ${res.status}`);
      } catch (err) {
        clearTimeout(timer);
        lastError = err;
      }
      if (attempt < maxAttempts) {
        const delayMs = 300 * Math.pow(2, attempt - 1);
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
    throw lastError || new Error("Network request failed");
  },

  async pairExtension({ pairingCode, deviceName = "Chrome Extension", functionsUrl = null }) {
    const base = (functionsUrl || this.functionsBaseUrl).replace(/\/$/, "");
    const auth = getAuth();
    const res = await this.fetchWithRetry(
      `${base}/extension-sync`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "apikey": auth?.supabaseAnonKey || ""
        },
        body: JSON.stringify({
          action: "exchange_pairing_code",
          pairing_code: String(pairingCode || "").trim(),
          device_name: String(deviceName || "Chrome Extension").slice(0, 80)
        })
      },
      2,
      8000
    );
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data?.ok) {
      throw new Error(data?.error || `Pairing failed (HTTP ${res.status})`);
    }
    return data;
  },

  async syncVisitEvents({ events, deviceToken, functionsUrl = null }) {
    const base = (functionsUrl || this.functionsBaseUrl).replace(/\/$/, "");
    const auth = getAuth();
    const res = await this.fetchWithRetry(
      `${base}/extension-sync`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "apikey": auth?.supabaseAnonKey || "",
          "X-Extension-Device-Token": String(deviceToken || "")
        },
        body: JSON.stringify({
          action: "ingest_events",
          events
        })
      },
      3,
      8000
    );
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data?.ok) {
      const err = new Error(data?.error || `Sync failed (HTTP ${res.status})`);
      err.status = res.status;
      err.code = data?.error_code || null;
      throw err;
    }
    return data;
  },

  async scan({ content, type = "url", allowAi = true, engineMode = "offline", allowExperimental = false, context = null }) {
    const engine = getEngine();
    const scanOptions = context ? { allowExperimental, context } : { allowExperimental };

    // 1. If configured to run offline or network unavailable, use built-in engine
    if (engineMode === "offline" || !engine) {
      const result = type === "url" ? engine?.scanUrl(content, scanOptions) : engine?.scanText(content, scanOptions);
      return {
        ...result,
        detection_method: result?.detection_method || "rules",
        is_offline: true
      };
    }

    // 2. Server API request
    try {
      const storage = getStorage();
      const auth = getAuth();
      const session = storage ? await storage.getSession() : null;
      const headers = {
        "Content-Type": "application/json",
        "apikey": auth?.supabaseAnonKey || ""
      };
      if (session?.access_token) {
        headers["Authorization"] = `Bearer ${session.access_token}`;
      }

      const res = await fetch(`${this.functionsBaseUrl}/analyze-scam`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          content,
          scan_type: type,
          allow_ai: allowAi
        })
      });

      if (!res.ok) {
        throw new Error(`Server returned status ${res.status}`);
      }

      return await res.json();
    } catch (err) {
      console.warn("Server analysis unavailable, falling back to local engine:", err);
      // Graceful fallback to local engine
      const local = type === "url" ? engine.scanUrl(content, scanOptions) : engine.scanText(content, scanOptions);
      return {
        ...local,
        detection_method: local?.detection_method || "rules",
        is_fallback: true
      };
    }
  },

  async verifyPayment({ content, type = "upi_id", allowAi = true, engineMode = "offline", allowExperimental = false }) {
    const engine = getEngine();
    const scanOptions = { allowExperimental };

    if (engineMode === "offline" || !engine) {
      const result = engine?.scanPayment(content, type, scanOptions);
      return {
        ...result,
        detection_method: result?.detection_method || "rules",
        is_offline: true
      };
    }

    try {
      const storage = getStorage();
      const auth = getAuth();
      const session = storage ? await storage.getSession() : null;
      const headers = {
        "Content-Type": "application/json",
        "apikey": auth?.supabaseAnonKey || ""
      };
      if (session?.access_token) {
        headers["Authorization"] = `Bearer ${session.access_token}`;
      }

      const res = await fetch(`${this.functionsBaseUrl}/verify-payment-risk`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          content,
          input_type: type,
          allow_ai: allowAi
        })
      });

      if (!res.ok) throw new Error(`Server returned ${res.status}`);
      return await res.json();
    } catch (err) {
      console.warn("Payment verification backend unavailable, falling back to local engine:", err);
      const local = engine.scanPayment(content, type, scanOptions);
      return {
        ...local,
        detection_method: local?.detection_method || "rules",
        is_fallback: true
      };
    }
  },

  async getHistory(limit = 20, offset = 0, riskLevel = "all") {
    const session = await ScamStorage.getSession();
    if (!session?.access_token) return { scans: [], total: 0 };

    const res = await fetch(
      `${this.functionsBaseUrl}/get-scan-history?limit=${limit}&offset=${offset}&risk_level=${riskLevel}`,
      {
        headers: {
          "Authorization": `Bearer ${session.access_token}`,
          "apikey": ScamAuth.supabaseAnonKey
        }
      }
    );

    if (!res.ok) throw new Error("Failed to fetch scan history");
    return await res.json();
  },

  async submitFeedback(scanId, feedbackType, comment = "") {
    const session = await ScamStorage.getSession();
    if (!session?.access_token) throw new Error("Must be logged in to submit feedback");

    const res = await fetch(`${this.functionsBaseUrl}/submit-feedback`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${session.access_token}`,
        "apikey": ScamAuth.supabaseAnonKey
      },
      body: JSON.stringify({ scan_id: scanId, feedback_type: feedbackType, comment })
    });

    if (!res.ok) throw new Error("Failed to record feedback");
    return await res.json();
  }
};

if (typeof module !== "undefined" && module.exports) {
  module.exports = ScamApi;
}
