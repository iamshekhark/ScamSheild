// ScamShield Secure Local Storage Wrapper
// Safely stores session credentials and local user preferences without exposing passwords.

const ScamStorage = {
  async get(keys) {
    return new Promise((resolve) => {
      chrome.storage.local.get(keys, (result) => resolve(result || {}));
    });
  },

  async set(items) {
    return new Promise((resolve) => {
      chrome.storage.local.set(items, () => resolve());
    });
  },

  async remove(keys) {
    return new Promise((resolve) => {
      chrome.storage.local.remove(keys, () => resolve());
    });
  },

  async clearSession() {
    await this.remove(["session", "user_profile", "lastScan"]);
  },

  async getSession() {
    const { session } = await this.get("session");
    return session || null;
  },

  async setSession(session) {
    await this.set({ session });
  },

  async getPreferences() {
    const { preferences } = await this.get("preferences");
    return {
      save_history: true,
      allow_ai: true,
      engine_mode: "offline", // 'offline' or 'server'
      dashboard_url: "http://localhost:5173",
      auto_protect: true,
      theme: "system", // 'light' | 'dark' | 'system'
      ...(preferences || {})
    };
  },

  async setPreferences(preferences) {
    await this.set({ preferences });
    if (preferences && (preferences.theme === "light" || preferences.theme === "dark" || preferences.theme === "system")) {
      try {
        if (typeof localStorage !== "undefined") {
          localStorage.setItem("scamshield_theme", preferences.theme);
        }
      } catch {
        // ignore storage errors in non-DOM contexts
      }
    }
  },

  async getTheme() {
    const prefs = await this.getPreferences();
    const t = prefs.theme;
    return t === "light" || t === "dark" || t === "system" ? t : "system";
  },

  async setTheme(theme) {
    const normalized = theme === "light" || theme === "dark" || theme === "system" ? theme : "system";
    const current = await this.getPreferences();
    await this.setPreferences({ ...current, theme: normalized });
    return normalized;
  },

  async getTabScan(tabId) {
    if (!tabId) return null;
    const key = `tab_scan_${tabId}`;
    const data = await this.get(key);
    return data[key] || null;
  },

  async setTabScan(tabId, scan) {
    if (!tabId) return;
    const key = `tab_scan_${tabId}`;
    await this.set({ [key]: scan, lastScan: scan });
  },

  async cleanupTabScan(tabId) {
    if (!tabId) return;
    await this.remove(`tab_scan_${tabId}`);
  },

  async getSyncConfig() {
    const { extension_sync_config } = await this.get("extension_sync_config");
    return {
      sync_enabled: false,
      paused: false,
      full_url_sync: false,
      retention_days: 30,
      device_id: null,
      device_name: "Chrome Extension",
      device_token: null,
      paired_email: null,
      last_sync_at: null,
      last_sync_error: null,
      ...(extension_sync_config || {})
    };
  },

  async setSyncConfig(patch) {
    const current = await this.getSyncConfig();
    const next = { ...current, ...(patch || {}) };
    await this.set({ extension_sync_config: next });
    return next;
  },

  async getPendingVisitQueue() {
    const { pending_visit_queue } = await this.get("pending_visit_queue");
    return Array.isArray(pending_visit_queue) ? pending_visit_queue : [];
  },

  async enqueueVisitEvent(event) {
    if (!event || !event.event_id || !event.domain) return [];
    const queue = await this.getPendingVisitQueue();
    if (queue.some((item) => item.event_id === event.event_id)) {
      return queue;
    }
    const next = [
      ...queue,
      {
        ...event,
        retry_count: Number(event.retry_count || 0),
        next_retry_at: Number(event.next_retry_at || 0)
      }
    ].slice(-250);
    await this.set({ pending_visit_queue: next });
    return next;
  },

  async removePendingVisitEvents(eventIds) {
    if (!Array.isArray(eventIds) || eventIds.length === 0) return;
    const drop = new Set(eventIds);
    const queue = await this.getPendingVisitQueue();
    const next = queue.filter((item) => !drop.has(item.event_id));
    await this.set({ pending_visit_queue: next });
  },

  async markQueueBackoff(eventIds, nextRetryDelayMs = 15000) {
    if (!Array.isArray(eventIds) || eventIds.length === 0) return;
    const target = new Set(eventIds);
    const now = Date.now();
    const queue = await this.getPendingVisitQueue();
    const next = [];
    for (const item of queue) {
      if (!target.has(item.event_id)) {
        next.push(item);
        continue;
      }
      const retries = Number(item.retry_count || 0) + 1;
      if (retries <= 6) {
        const backoff = Math.min(10 * 60 * 1000, nextRetryDelayMs * Math.pow(2, retries - 1));
        next.push({ ...item, retry_count: retries, next_retry_at: now + backoff });
      }
    }
    await this.set({ pending_visit_queue: next });
  },

  async getGuardAllowlist() {
    const { guard_allowlist } = await this.get("guard_allowlist");
    return Array.isArray(guard_allowlist) ? guard_allowlist : [];
  },

  async addToGuardAllowlist(hostname) {
    if (!hostname) return;
    const list = await this.getGuardAllowlist();
    if (!list.includes(hostname)) {
      await this.set({ guard_allowlist: [...list, hostname].slice(-100) });
    }
  },

  async getGuardOverrides() {
    const { guard_overrides } = await this.get("guard_overrides");
    const now = Date.now();
    const map = guard_overrides && typeof guard_overrides === "object" ? guard_overrides : {};
    const active = {};
    for (const [host, entry] of Object.entries(map)) {
      if (entry && (!entry.expiresAt || entry.expiresAt > now)) {
        active[host] = entry;
      }
    }
    return active;
  },

  async recordGuardOverride(hostname, url, decision = "proceed_unsafe") {
    if (!hostname) return;
    const current = await this.getGuardOverrides();
    current[hostname] = {
      decision,
      url: String(url || "").slice(0, 200),
      recordedAt: new Date().toISOString(),
      expiresAt: Date.now() + 60 * 60 * 1000 // 1 hour session override
    };
    await this.set({ guard_overrides: current });
  },

  async getCachedUrlScan(normalizedUrl) {
    if (!normalizedUrl) return null;
    const { guard_cache } = await this.get("guard_cache");
    const cache = guard_cache && typeof guard_cache === "object" ? guard_cache : {};
    const entry = cache[normalizedUrl];
    if (!entry || !entry.expiresAt || entry.expiresAt <= Date.now()) return null;
    return entry.result || null;
  },

  async setCachedUrlScan(normalizedUrl, result, ttlMs = 5 * 60 * 1000) {
    if (!normalizedUrl || !result) return;
    const { guard_cache } = await this.get("guard_cache");
    const cache = guard_cache && typeof guard_cache === "object" ? guard_cache : {};
    const now = Date.now();
    // Prune expired entries & cap size at 100
    const next = {};
    const keys = Object.keys(cache).filter((k) => cache[k]?.expiresAt > now).slice(-99);
    for (const k of keys) next[k] = cache[k];
    next[normalizedUrl] = { result, expiresAt: now + ttlMs };
    await this.set({ guard_cache: next });
  },

  async getLocalHistory() {
    const { local_scan_history } = await this.get("local_scan_history");
    return Array.isArray(local_scan_history) ? local_scan_history : [];
  },

  async addLocalScan(scan) {
    const existing = await this.getLocalHistory();
    const record = {
      id: scan.scan_id || `local_${Date.now()}`,
      scan_type: scan.input_type || scan.scan_type || "url",
      submitted_content: scan.content_preview || scan.submitted_content || "",
      normalized_domain: scan.normalized_domain || null,
      risk_score: scan.risk_score ?? 0,
      risk_level: (scan.risk_level || "safe").toLowerCase(),
      detection_method: scan.detection_method || "rules",
      explanation: scan.explanation || "",
      indicators: scan.indicators || scan.evidence || [],
      created_at: new Date().toISOString()
    };
    const next = [record, ...existing].slice(0, 50);
    await this.set({ local_scan_history: next });
    return record;
  }
};

if (typeof module !== "undefined" && module.exports) {
  module.exports = ScamStorage;
}
