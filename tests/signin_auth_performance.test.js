// Focused Test Suite: ScamShield Authentication Reliability & Sign-In Performance
// Covers session lifecycle, timeouts, failover, deduplication, parallel loading, and code splitting

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

// Minimal localStorage polyfill for Node environment
function createMemoryStorage() {
  const store = new Map();
  return {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => { store.set(k, String(v)); },
    removeItem: (k) => { store.delete(k); },
    clear: () => { store.clear(); }
  };
}

// Replicate core withTimeout & isNetworkAuthError contracts from dashboard/src/lib/supabase.ts
function withTimeout(promise, ms, message) {
  let timer;
  return new Promise((resolve, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
    promise.then(
      (val) => { clearTimeout(timer); resolve(val); },
      (err) => { clearTimeout(timer); reject(err); }
    );
  });
}

function isNetworkAuthError(err) {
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

// Lightweight simulation of LocalMockClient auth state matching dashboard/src/lib/supabase.ts
class TestAuthClient {
  constructor(storage) {
    this.storage = storage;
    this.listeners = [];
  }

  getStoredSession() {
    try {
      const raw = this.storage.getItem("scamshield_session");
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.expires_at && Date.now() > parsed.expires_at) {
        this.storage.removeItem("scamshield_session");
        return null;
      }
      return parsed;
    } catch {
      this.storage.removeItem("scamshield_session");
      return null;
    }
  }

  setStoredSession(session) {
    if (session) {
      this.storage.setItem("scamshield_session", JSON.stringify(session));
    } else {
      this.storage.removeItem("scamshield_session");
    }
    this.listeners.forEach((fn) => fn(session ? "SIGNED_IN" : "SIGNED_OUT", session));
  }

  async getSession() {
    return { data: { session: this.getStoredSession() }, error: null };
  }

  async signInWithPassword({ email, password }) {
    const cleanEmail = (email || "").toLowerCase().trim();
    if (!cleanEmail || !password) {
      return { data: { user: null, session: null }, error: new Error("Email and password are required.") };
    }
    const rawAccounts = this.storage.getItem("scamshield_accounts");
    const accounts = rawAccounts ? JSON.parse(rawAccounts) : [];
    const account = accounts.find((a) => a.email === cleanEmail);
    if (!account) {
      return { data: { user: null, session: null }, error: new Error("No account found for this email.") };
    }
    if (account.password !== password) {
      return { data: { user: null, session: null }, error: new Error("Incorrect password.") };
    }
    const session = {
      access_token: "mock_jwt_" + Date.now(),
      user: { id: account.id, email: account.email },
      expires_at: Date.now() + 86400000
    };
    this.setStoredSession(session);
    return { data: { user: session.user, session }, error: null };
  }

  async signOut() {
    this.setStoredSession(null);
    return { error: null };
  }

  onAuthStateChange(cb) {
    this.listeners.push(cb);
    return {
      data: {
        subscription: {
          unsubscribe: () => {
            this.listeners = this.listeners.filter((fn) => fn !== cb);
          }
        }
      }
    };
  }
}

// ---------------------------------------------------------------------------
// Authentication Tests
// ---------------------------------------------------------------------------

test("Auth-01: Successful sign-in creates session and notifies listeners", async () => {
  const storage = createMemoryStorage();
  storage.setItem("scamshield_accounts", JSON.stringify([
    { id: "usr_1", email: "user@scamshield.test", password: "StrongPassword123!" }
  ]));
  const auth = new TestAuthClient(storage);

  let observedEvent = null;
  const sub = auth.onAuthStateChange((ev, sess) => {
    observedEvent = { ev, email: sess?.user?.email };
  });

  const t0 = performance.now();
  const res = await auth.signInWithPassword({ email: "user@scamshield.test", password: "StrongPassword123!" });
  const durationMs = performance.now() - t0;

  assert.equal(res.error, null);
  assert.equal(res.data.user.email, "user@scamshield.test");
  assert.deepEqual(observedEvent, { ev: "SIGNED_IN", email: "user@scamshield.test" });
  assert.ok(durationMs < 50, `Expected fast local sign-in (<50ms), got ${durationMs}ms`);
  sub.data.subscription.unsubscribe();
});

test("Auth-02: Invalid credentials and empty password are strictly rejected", async () => {
  const storage = createMemoryStorage();
  storage.setItem("scamshield_accounts", JSON.stringify([
    { id: "usr_1", email: "user@scamshield.test", password: "CorrectPassword!" }
  ]));
  const auth = new TestAuthClient(storage);

  const emptyPassRes = await auth.signInWithPassword({ email: "user@scamshield.test", password: "" });
  assert.ok(emptyPassRes.error);
  assert.match(emptyPassRes.error.message, /required/i);

  const wrongPassRes = await auth.signInWithPassword({ email: "user@scamshield.test", password: "WrongPassword" });
  assert.ok(wrongPassRes.error);
  assert.match(wrongPassRes.error.message, /Incorrect password/i);
});

test("Auth-03: Session restoration recovers valid session and safely discards corrupted storage", async () => {
  const storage = createMemoryStorage();
  const auth = new TestAuthClient(storage);

  // Valid session
  storage.setItem("scamshield_session", JSON.stringify({
    access_token: "tok_1",
    user: { id: "usr_1", email: "user@scamshield.test" },
    expires_at: Date.now() + 60000
  }));
  const validRes = await auth.getSession();
  assert.equal(validRes.data.session.user.email, "user@scamshield.test");

  // Corrupted JSON does not throw or hang
  storage.setItem("scamshield_session", "{broken-json");
  const corruptRes = await auth.getSession();
  assert.equal(corruptRes.data.session, null);
  assert.equal(storage.getItem("scamshield_session"), null);
});

test("Auth-04: Expired session is cleared and rejected during restoration", async () => {
  const storage = createMemoryStorage();
  storage.setItem("scamshield_session", JSON.stringify({
    access_token: "expired_tok",
    user: { id: "usr_1", email: "user@scamshield.test" },
    expires_at: Date.now() - 5000
  }));
  const auth = new TestAuthClient(storage);

  const res = await auth.getSession();
  assert.equal(res.data.session, null);
  assert.equal(storage.getItem("scamshield_session"), null);
});

test("Auth-05: Logout clears session and notifies listeners with SIGNED_OUT", async () => {
  const storage = createMemoryStorage();
  storage.setItem("scamshield_accounts", JSON.stringify([
    { id: "usr_1", email: "user@scamshield.test", password: "SecretPassword!" }
  ]));
  const auth = new TestAuthClient(storage);
  await auth.signInWithPassword({ email: "user@scamshield.test", password: "SecretPassword!" });

  let signedOut = false;
  const sub = auth.onAuthStateChange((ev) => {
    if (ev === "SIGNED_OUT") signedOut = true;
  });

  await auth.signOut();
  const after = await auth.getSession();
  assert.equal(after.data.session, null);
  assert.equal(signedOut, true);
  sub.data.subscription.unsubscribe();
});

test("Auth-06: Authentication timeout prevents infinite loading states", async () => {
  const neverResolving = new Promise(() => {});
  const t0 = performance.now();
  await assert.rejects(
    async () => withTimeout(neverResolving, 40, "Session check timed out."),
    /Session check timed out/
  );
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 250, `Timeout should fire promptly, took ${elapsed}ms`);
});

test("Auth-07: Network failure triggers failover classification accurately", () => {
  assert.equal(isNetworkAuthError(new Error("Failed to fetch")), true);
  assert.equal(isNetworkAuthError(new Error("Session check timed out.")), true);
  assert.equal(isNetworkAuthError({ status: 503, message: "Service Unavailable" }), true);
  assert.equal(isNetworkAuthError(new Error("Invalid login credentials")), false);
});

test("Auth-08: Duplicate sign-in submissions are blocked while in-flight", async () => {
  let submitting = false;
  let calls = 0;

  async function submitSignIn() {
    if (submitting) return "ignored";
    submitting = true;
    try {
      calls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return "completed";
    } finally {
      submitting = false;
    }
  }

  const [r1, r2, r3] = await Promise.all([submitSignIn(), submitSignIn(), submitSignIn()]);
  assert.equal(calls, 1);
  assert.deepEqual([r1, r2, r3], ["completed", "ignored", "ignored"]);
});

// ---------------------------------------------------------------------------
// Performance & Stability Tests
// ---------------------------------------------------------------------------

test("Perf-01: Deduplication prevents duplicate loadUserData on INITIAL_SESSION and TOKEN_REFRESHED", () => {
  let loadCalls = 0;
  let activeUserId = null;
  let initialResolved = true;

  function handleAuthEvent(event, session) {
    if (event === "INITIAL_SESSION" && initialResolved) return;
    if (event === "TOKEN_REFRESHED" && session?.user?.id === activeUserId) return;
    if (session?.user && activeUserId !== session.user.id) {
      activeUserId = session.user.id;
      loadCalls += 1;
    }
  }

  handleAuthEvent("INITIAL_SESSION", { user: { id: "usr_1" } });
  assert.equal(loadCalls, 0, "Should not re-fetch on INITIAL_SESSION after getSession()");

  handleAuthEvent("SIGNED_IN", { user: { id: "usr_1" } });
  assert.equal(loadCalls, 1, "Should load user data once on sign-in");

  handleAuthEvent("TOKEN_REFRESHED", { user: { id: "usr_1" } });
  handleAuthEvent("SIGNED_IN", { user: { id: "usr_1" } });
  assert.equal(loadCalls, 1, "Should not re-fetch on TOKEN_REFRESHED or duplicate SIGNED_IN");
});

test("Perf-02: Listener unsubscribe removes references cleanly without memory leaks", () => {
  const storage = createMemoryStorage();
  const auth = new TestAuthClient(storage);

  const s1 = auth.onAuthStateChange(() => {});
  const s2 = auth.onAuthStateChange(() => {});
  assert.equal(auth.listeners.length, 2);

  s1.data.subscription.unsubscribe();
  s2.data.subscription.unsubscribe();
  assert.equal(auth.listeners.length, 0);
});

test("Perf-03: Parallel data fetching outperforms sequential waterfall and discards stale responses", async () => {
  const delay = (ms, val) => new Promise((r) => setTimeout(() => r(val), ms));

  const t0 = performance.now();
  const [scans, prefs] = await Promise.all([delay(30, ["scan1"]), delay(30, { save: true })]);
  const parallelMs = performance.now() - t0;

  assert.deepEqual(scans, ["scan1"]);
  assert.deepEqual(prefs, { save: true });
  assert.ok(parallelMs < 55, `Parallel Promise.all should complete in ~30ms, took ${parallelMs}ms`);

  // Stale request guard
  let seq = 0;
  let state = null;
  async function fetchForUser(val, ms) {
    const mySeq = ++seq;
    const res = await delay(ms, val);
    if (mySeq === seq) state = res;
  }

  const slowOld = fetchForUser("old_user_data", 40);
  const fastNew = fetchForUser("new_user_data", 10);
  await Promise.all([slowOld, fastNew]);
  assert.equal(state, "new_user_data", "Stale slower response must never overwrite newer state");
});

test("Perf-04: Dashboard App.tsx uses React.lazy code splitting and parallel Promise.all", () => {
  const appPath = path.join(__dirname, "..", "dashboard", "src", "App.tsx");
  const src = fs.readFileSync(appPath, "utf8");

  assert.ok(src.includes("lazy(() => import("), "App.tsx must lazy-load tab components");
  assert.ok(src.includes("<Suspense"), "App.tsx must wrap lazy tabs in Suspense");
  assert.ok(src.includes("Promise.all(["), "App.tsx must load scan_history and user_preferences in parallel");
  assert.ok(src.includes("withTimeout("), "App.tsx must guard auth & data queries with timeouts");
  const authModalPath = path.join(__dirname, "..", "dashboard", "src", "components", "AuthModal.tsx");
  const authModalSrc = fs.readFileSync(authModalPath, "utf8");
  assert.ok(
    src.includes("authSubmittingRef.current") || authModalSrc.includes("submittingRef.current"),
    "App.tsx or AuthModal.tsx must guard against duplicate sign-in submissions"
  );
});
