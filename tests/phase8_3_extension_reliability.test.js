const test = require("node:test");
const assert = require("node:assert/strict");

function createChromeStorageMock() {
  const store = {};
  return {
    store,
    local: {
      get(keys, cb) {
        const result = {};
        if (Array.isArray(keys)) {
          keys.forEach((k) => {
            if (k in store) result[k] = store[k];
          });
        } else if (typeof keys === "string") {
          if (keys in store) result[keys] = store[keys];
        } else if (keys && typeof keys === "object") {
          Object.keys(keys).forEach((k) => {
            result[k] = k in store ? store[k] : keys[k];
          });
        } else {
          Object.assign(result, store);
        }
        if (cb) cb(result);
        return Promise.resolve(result);
      },
      set(obj, cb) {
        Object.assign(store, obj);
        if (cb) cb();
        return Promise.resolve();
      },
      remove(keys, cb) {
        const list = Array.isArray(keys) ? keys : [keys];
        list.forEach((k) => delete store[k]);
        if (cb) cb();
        return Promise.resolve();
      }
    }
  };
}

function setupGlobals(fetchImpl) {
  const storageMock = createChromeStorageMock();
  global.chrome = {
    storage: storageMock,
    runtime: { lastError: null },
    action: {
      setBadgeText() {},
      setBadgeBackgroundColor() {}
    },
    tabs: {
      sendMessage(_id, _msg, cb) { if (cb) cb(); }
    }
  };
  global.fetch = fetchImpl || (async () => ({ ok: true, status: 200, json: async () => ({}) }));
  global.ScamEngine = require("../extension/rules.js");
  global.ScamStorage = require("../extension/storage.js");
  global.ScamApi = require("../extension/api.js");
  delete require.cache[require.resolve("../extension/background.js")];
  const background = require("../extension/background.js");
  return { storageMock, background };
}

test("Phase 8.3: ScamStorage sync config defaults, queue idempotency, cap, and tab cleanup", async () => {
  const { storageMock } = setupGlobals();

  await ScamStorage.setTabScan(42, { risk_score: 10, risk_level: "SAFE" });
  assert.ok(storageMock.store.tab_scan_42);
  await ScamStorage.cleanupTabScan(42);
  assert.equal(storageMock.store.tab_scan_42, undefined);

  const defaults = await ScamStorage.getSyncConfig();
  assert.equal(defaults.sync_enabled, false);
  assert.equal(defaults.full_url_sync, false);
  assert.equal(defaults.retention_days, 30);

  await ScamStorage.enqueueVisitEvent({ event_id: "evt-1", domain: "example.com" });
  await ScamStorage.enqueueVisitEvent({ event_id: "evt-1", domain: "example.com" });
  let q = await ScamStorage.getPendingVisitQueue();
  assert.equal(q.length, 1);

  for (let i = 0; i < 260; i++) {
    await ScamStorage.enqueueVisitEvent({ event_id: `evt-bulk-${i}`, domain: "example.com" });
  }
  q = await ScamStorage.getPendingVisitQueue();
  assert.equal(q.length, 250);

  await ScamStorage.markQueueBackoff(["evt-bulk-259"], 30_000);
  q = await ScamStorage.getPendingVisitQueue();
  const last = q.find((e) => e.event_id === "evt-bulk-259");
  assert.equal(last.retry_count, 1);
  assert.ok(last.next_retry_at > Date.now());

  await ScamStorage.removePendingVisitEvents(["evt-bulk-259"]);
  q = await ScamStorage.getPendingVisitQueue();
  assert.equal(q.find((e) => e.event_id === "evt-bulk-259"), undefined);
});

test("Phase 8.3: ScamApi.fetchWithRetry retries 503 and does not retry 401", async () => {
  let calls503 = 0;
  setupGlobals(async () => {
    calls503 += 1;
    if (calls503 < 3) {
      return { ok: false, status: 503, json: async () => ({ error: "unavailable" }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  });

  const okRes = await ScamApi.fetchWithRetry("https://example.test/api", { method: "POST" }, 3, 2000);
  assert.equal(okRes.status, 200);
  assert.equal(calls503, 3);

  let calls401 = 0;
  setupGlobals(async () => {
    calls401 += 1;
    return { ok: false, status: 401, json: async () => ({ error: "unauthorized" }) };
  });
  const authRes = await ScamApi.fetchWithRetry("https://example.test/api", { method: "POST" }, 3, 2000);
  assert.equal(authRes.status, 401);
  assert.equal(calls401, 1);
});

test("Phase 8.3: buildVisitEventPayload respects privacy settings & strips query strings", () => {
  const { background } = setupGlobals();

  const domainOnly = background.buildVisitEventPayload({
    url: "https://user:pass@bank.example.com/login?token=secret123#frag",
    normalizedUrl: "https://bank.example.com/login?token=secret123",
    hostname: "bank.example.com",
    tabTitle: "Secret Account",
    record: { risk_score: 0, risk_level: "SAFE", indicators: [] },
    scanStatus: "completed",
    fullUrlSync: false
  });
  assert.equal(domainOnly.domain, "bank.example.com");
  assert.equal(domainOnly.normalized_url, null);
  assert.equal(domainOnly.page_title, null);

  const fullUrl = background.buildVisitEventPayload({
    url: "https://bank.example.com/login?token=secret123#frag",
    normalizedUrl: "https://bank.example.com/login?token=secret123",
    hostname: "bank.example.com",
    tabTitle: "Account Portal",
    record: { risk_score: 0, risk_level: "SAFE", indicators: [] },
    scanStatus: "completed",
    fullUrlSync: true
  });
  assert.equal(fullUrl.normalized_url, "https://bank.example.com/login");
  assert.equal(fullUrl.page_title, "Account Portal");
});

test("Phase 8.3: incognito tabs are never persisted to history or sync queue", async () => {
  const { background } = setupGlobals();
  await ScamStorage.setSyncConfig({
    sync_enabled: true,
    paused: false,
    device_token: "dev_tok_123"
  });

  await background.runAutomaticScan(99, "https://example.com/private", null, {
    incognito: true,
    forceRescan: true
  });

  const history = await ScamStorage.getLocalHistory();
  const queue = await ScamStorage.getPendingVisitQueue();
  assert.equal(history.length, 0);
  assert.equal(queue.length, 0);
});

test("Phase 8.3: flushPendingVisitQueue handles 200 OK, 503 backoff, and 401 revocation", async () => {
  let mode = "ok";
  const { background } = setupGlobals(async () => {
    if (mode === "ok") {
      return { ok: true, status: 200, json: async () => ({ ok: true, inserted: 1 }) };
    }
    if (mode === "503") {
      return { ok: false, status: 503, json: async () => ({ error: "Service Unavailable" }) };
    }
    return { ok: false, status: 401, json: async () => ({ error: "Device revoked" }) };
  });

  await ScamStorage.setSyncConfig({
    sync_enabled: true,
    paused: false,
    device_token: "tok-valid"
  });
  await ScamStorage.enqueueVisitEvent({ event_id: "evt-ok", domain: "google.com" });

  const resOk = await background.flushPendingVisitQueue();
  assert.equal(resOk.flushed, 1);
  assert.equal((await ScamStorage.getPendingVisitQueue()).length, 0);

  mode = "503";
  await ScamStorage.enqueueVisitEvent({ event_id: "evt-retry", domain: "github.com" });
  const res503 = await background.flushPendingVisitQueue();
  assert.equal(res503.flushed, 0);
  const qAfter503 = await ScamStorage.getPendingVisitQueue();
  assert.equal(qAfter503.length, 1);
  assert.ok(qAfter503[0].retry_count >= 1);

  mode = "401";
  await ScamStorage.enqueueVisitEvent({ event_id: "evt-revoked", domain: "mozilla.org" });
  const res401 = await background.flushPendingVisitQueue();
  assert.equal(res401.revoked, true);
  const cfg = await ScamStorage.getSyncConfig();
  assert.equal(cfg.device_token, null);
  assert.equal(cfg.sync_enabled, false);
});
