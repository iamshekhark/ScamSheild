const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

function sha256(val) {
  return crypto.createHash("sha256").update(val).digest("hex");
}

function createPersistentChromeMock() {
  const store = {};
  return {
    store,
    chrome: {
      storage: {
        local: {
          get(keys, cb) {
            const out = {};
            if (Array.isArray(keys)) keys.forEach((k) => { if (k in store) out[k] = store[k]; });
            else if (typeof keys === "string") { if (keys in store) out[keys] = store[keys]; }
            else if (keys && typeof keys === "object") Object.keys(keys).forEach((k) => { out[k] = k in store ? store[k] : keys[k]; });
            else Object.assign(out, store);
            if (cb) cb(out);
            return Promise.resolve(out);
          },
          set(obj, cb) {
            Object.assign(store, obj);
            if (cb) cb();
            return Promise.resolve();
          },
          remove(keys, cb) {
            (Array.isArray(keys) ? keys : [keys]).forEach((k) => delete store[k]);
            if (cb) cb();
            return Promise.resolve();
          }
        }
      },
      runtime: { lastError: null },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
      tabs: { sendMessage(_id, _msg, cb) { if (cb) cb(); } }
    }
  };
}

function createMockSyncBackend() {
  const pairingCodes = [];
  const devices = [];
  const events = [];
  const privacy = new Map();

  function getUserIdFromJwt(authHeader) {
    if (!authHeader || !authHeader.startsWith("Bearer jwt_")) return null;
    return authHeader.slice("Bearer jwt_".length);
  }

  return {
    devices,
    events,
    privacy,
    async fetch(url, opts = {}) {
      if (!String(url).endsWith("/extension-sync")) {
        return { ok: false, status: 404, json: async () => ({ error: "Not found" }) };
      }
      const headers = opts.headers || {};
      const body = JSON.parse(opts.body || "{}");
      const action = body.action;

      if (action === "create_pairing_code") {
        const userId = getUserIdFromJwt(headers.Authorization);
        if (!userId) return { ok: false, status: 401, json: async () => ({ ok: false, error_code: "AUTH_REQUIRED" }) };
        const recent = pairingCodes.filter((c) => c.user_id === userId && Date.now() - c.created_at < 600_000);
        if (recent.length >= 5) return { ok: false, status: 429, json: async () => ({ ok: false, error_code: "RATE_LIMITED" }) };
        const code = `PAIR-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
        const expiresAt = body.force_expired ? Date.now() - 1000 : Date.now() + 600_000;
        pairingCodes.push({
          id: `pc_${pairingCodes.length + 1}`,
          user_id: userId,
          code_hash: sha256(code.replace(/[^A-Z0-9]/g, "")),
          expires_at: expiresAt,
          used_at: null,
          created_at: Date.now()
        });
        return { ok: true, status: 200, json: async () => ({ ok: true, pairing_code: code, expires_at: new Date(expiresAt).toISOString() }) };
      }

      if (action === "exchange_pairing_code") {
        const norm = String(body.pairing_code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
        const hash = sha256(norm);
        const row = pairingCodes.find((c) => c.code_hash === hash && !c.used_at && c.expires_at > Date.now());
        if (!row) return { ok: false, status: 401, json: async () => ({ ok: false, error_code: "INVALID_OR_EXPIRED_CODE", error: "Pairing code is invalid or expired" }) };
        row.used_at = Date.now();
        const token = `ss_dev_${crypto.randomBytes(16).toString("hex")}`;
        const dev = {
          id: `dev_${devices.length + 1}`,
          user_id: row.user_id,
          device_name: body.device_name || "Chrome",
          token_hash: sha256(token),
          token_prefix: token.slice(0, 12),
          status: "active"
        };
        devices.push(dev);
        if (!privacy.has(row.user_id)) {
          privacy.set(row.user_id, { website_history_sync_enabled: false, full_url_sync_enabled: false, retention_days: 30 });
        }
        return { ok: true, status: 200, json: async () => ({ ok: true, device_id: dev.id, device_name: dev.device_name, device_token: token, user_email: `${row.user_id}@test.local` }) };
      }

      if (action === "update_privacy_settings") {
        const userId = getUserIdFromJwt(headers.Authorization);
        if (!userId) return { ok: false, status: 401, json: async () => ({ ok: false }) };
        const prev = privacy.get(userId) || { website_history_sync_enabled: false, full_url_sync_enabled: false, retention_days: 30 };
        const next = {
          website_history_sync_enabled: typeof body.website_history_sync_enabled === "boolean" ? body.website_history_sync_enabled : prev.website_history_sync_enabled,
          full_url_sync_enabled: typeof body.full_url_sync_enabled === "boolean" ? body.full_url_sync_enabled : prev.full_url_sync_enabled,
          retention_days: body.retention_days || prev.retention_days
        };
        privacy.set(userId, next);
        return { ok: true, status: 200, json: async () => ({ ok: true, settings: next }) };
      }

      if (action === "ingest_events") {
        const tok = headers["X-Extension-Device-Token"] || "";
        const dev = devices.find((d) => d.token_hash === sha256(tok) && d.status === "active");
        if (!dev) return { ok: false, status: 401, json: async () => ({ ok: false, error_code: "DEVICE_REVOKED" }) };
        const p = privacy.get(dev.user_id);
        if (!p?.website_history_sync_enabled) return { ok: true, status: 200, json: async () => ({ ok: true, inserted: 0, sync_paused: true }) };
        let inserted = 0;
        for (const ev of body.events || []) {
          if (!events.some((existing) => existing.user_id === dev.user_id && existing.event_id === ev.event_id)) {
            events.push({
              ...ev,
              user_id: dev.user_id,
              device_id: dev.id,
              normalized_url: p.full_url_sync_enabled ? ev.normalized_url : null,
              page_title: p.full_url_sync_enabled ? ev.page_title : null
            });
            inserted += 1;
          }
        }
        return { ok: true, status: 200, json: async () => ({ ok: true, inserted }) };
      }

      if (action === "revoke_device") {
        const userId = getUserIdFromJwt(headers.Authorization);
        if (!userId) return { ok: false, status: 401, json: async () => ({ ok: false }) };
        const dev = devices.find((d) => d.id === body.device_id && d.user_id === userId);
        if (!dev) return { ok: false, status: 404, json: async () => ({ ok: false, error: "Not found" }) };
        dev.status = "revoked";
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }

      if (action === "delete_history") {
        const userId = getUserIdFromJwt(headers.Authorization);
        if (!userId) return { ok: false, status: 401, json: async () => ({ ok: false }) };
        for (let i = events.length - 1; i >= 0; i--) {
          if (events[i].user_id === userId && (!body.domain || events[i].domain === body.domain)) {
            events.splice(i, 1);
          }
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }

      return { ok: false, status: 400, json: async () => ({ ok: false }) };
    }
  };
}

test("Phase 8.6 E2E: pairing, opt-in sync, offline queue, restart, idempotency, privacy, revocation & RLS isolation", async () => {
  const { chrome } = createPersistentChromeMock();
  const backend = createMockSyncBackend();
  let offline = false;

  global.chrome = chrome;
  global.fetch = async (url, opts) => {
    if (offline) throw new Error("Network offline");
    return backend.fetch(url, opts);
  };
  global.ScamEngine = require("../extension/rules.js");
  global.ScamStorage = require("../extension/storage.js");
  global.ScamApi = require("../extension/api.js");
  delete require.cache[require.resolve("../extension/background.js")];
  let background = require("../extension/background.js");

  // 1. Invalid auth rejected
  const unauthRes = await backend.fetch("https://x/extension-sync", {
    method: "POST",
    body: JSON.stringify({ action: "create_pairing_code" })
  });
  assert.equal(unauthRes.status, 401);

  // 2. Expired pairing code rejected
  const expCodeRes = await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userA" },
    body: JSON.stringify({ action: "create_pairing_code", force_expired: true })
  });
  const expData = await expCodeRes.json();
  await assert.rejects(() => ScamApi.pairExtension({ pairingCode: expData.pairing_code }), /invalid or expired/i);

  // 3. Valid pairing code created & exchanged once
  const codeRes = await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userA" },
    body: JSON.stringify({ action: "create_pairing_code" })
  });
  const { pairing_code } = await codeRes.json();
  const paired = await ScamApi.pairExtension({ pairingCode: pairing_code, deviceName: "Work Chrome" });
  assert.ok(paired.device_token.startsWith("ss_dev_"));

  // Single-use check: second exchange must fail
  await assert.rejects(() => ScamApi.pairExtension({ pairingCode: pairing_code }), /invalid or expired/i);

  // 4. Configure extension with paired token & opt-in enabled on dashboard
  await ScamStorage.setSyncConfig({
    device_id: paired.device_id,
    device_name: paired.device_name,
    device_token: paired.device_token,
    sync_enabled: true,
    paused: false
  });
  await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userA" },
    body: JSON.stringify({ action: "update_privacy_settings", website_history_sync_enabled: true, full_url_sync_enabled: false })
  });

  // 5. Visit capture + incognito exclusion
  await background.runAutomaticScan(1, "https://example.org/checkout?token=abc", null, { forceRescan: true, incognito: false });
  await background.runAutomaticScan(2, "https://secret.incognito.example/", null, { forceRescan: true, incognito: true });
  await new Promise((r) => setTimeout(r, 50));

  assert.equal(backend.events.length, 1);
  assert.equal(backend.events[0].domain, "example.org");
  assert.equal(backend.events[0].normalized_url, null); // full_url_sync_enabled = false

  // 6. Offline queue + MV3 restart recovery
  offline = true;
  await background.enqueueVisitIfEnabled({
    url: "https://offline-site.test/path",
    normalizedUrl: "https://offline-site.test/path",
    hostname: "offline-site.test",
    record: { risk_score: 70, risk_level: "HIGH", indicators: [{ code: "TEST", title: "Risk", severity: "HIGH" }] },
    scanStatus: "completed"
  });
  assert.equal((await ScamStorage.getPendingVisitQueue()).length, 1);

  // Simulate MV3 worker restart: reload background.js and bring network back
  delete require.cache[require.resolve("../extension/background.js")];
  background = require("../extension/background.js");
  offline = false;
  await ScamStorage.set({
    pending_visit_queue: (await ScamStorage.getPendingVisitQueue()).map((item) => ({ ...item, next_retry_at: 0 }))
  });
  const flushRes = await background.flushPendingVisitQueue();
  assert.equal(flushRes.flushed, 1);
  assert.equal(backend.events.length, 2);

  // 7. Duplicate event_id idempotency
  const dupEvt = { event_id: "dup-evt-1", domain: "dup.test", risk_score: 10, risk_category: "LOW", scan_status: "completed" };
  await ScamApi.syncVisitEvents({ events: [dupEvt, dupEvt], deviceToken: paired.device_token });
  assert.equal(backend.events.filter((e) => e.event_id === "dup-evt-1").length, 1);

  // 8. Cross-user isolation (User B cannot revoke User A's device)
  const crossRevoke = await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userB" },
    body: JSON.stringify({ action: "revoke_device", device_id: paired.device_id })
  });
  assert.equal(crossRevoke.status, 404);

  // 9. History deletion
  await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userA" },
    body: JSON.stringify({ action: "delete_history" })
  });
  assert.equal(backend.events.length, 0);

  // 10. Multiple connected devices & disabled synchronization
  const code2Res = await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userA" },
    body: JSON.stringify({ action: "create_pairing_code" })
  });
  const code2Data = await code2Res.json();
  const paired2 = await ScamApi.pairExtension({ pairingCode: code2Data.pairing_code, deviceName: "Home Chrome" });
  assert.ok(paired2.device_token.startsWith("ss_dev_"));

  // Disable synchronization on dashboard -> ingest returns sync_paused without revoking token
  await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userA" },
    body: JSON.stringify({ action: "update_privacy_settings", website_history_sync_enabled: false })
  });
  const pausedIngest = await ScamApi.syncVisitEvents({
    events: [{ event_id: "paused-evt-1", domain: "paused.test", risk_score: 0, risk_category: "SAFE", scan_status: "completed" }],
    deviceToken: paired2.device_token
  });
  assert.equal(pausedIngest.sync_paused, true);
  assert.equal(pausedIngest.inserted, 0);

  // Re-enable sync -> Device 2 still works even after Device 1 is revoked
  await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userA" },
    body: JSON.stringify({ action: "update_privacy_settings", website_history_sync_enabled: true })
  });

  // 11. Device revocation -> extension wipes token on 401 for Device 1, while Device 2 remains active
  await backend.fetch("https://x/extension-sync", {
    method: "POST",
    headers: { Authorization: "Bearer jwt_userA" },
    body: JSON.stringify({ action: "revoke_device", device_id: paired.device_id })
  });
  await ScamStorage.enqueueVisitEvent({ event_id: "after-revoke-1", domain: "post-revoke.test" });
  const postRevoke = await background.flushPendingVisitQueue();
  assert.equal(postRevoke.revoked, true);
  assert.equal((await ScamStorage.getSyncConfig()).device_token, null);

  const dev2Active = await ScamApi.syncVisitEvents({
    events: [{ event_id: "dev2-evt-1", domain: "multi-device.test", risk_score: 5, risk_category: "LOW", scan_status: "completed" }],
    deviceToken: paired2.device_token
  });
  assert.equal(dev2Active.inserted, 1);
});
