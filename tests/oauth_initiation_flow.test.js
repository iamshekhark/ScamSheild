// Focused Test Suite: Gmail & Outlook OAuth Initiation, Edge Function Invocation, and CORS Security
// Covers Edge Function contracts, JWT transmission, provider URLs, diagnostics, and CORS preflight

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

// ---------------------------------------------------------------------------
// 1. Simulated CORS & start-email-oauth Edge Function matching repo source
// ---------------------------------------------------------------------------
const ALLOWED_ORIGINS = [
  "http://localhost:5173",
  "http://localhost:5174",
  "http://localhost:3000",
  "http://127.0.0.1:5173",
  "http://127.0.0.1:5174",
  "http://127.0.0.1:3000"
];

function isAllowedOrigin(origin) {
  if (!origin) return false;
  return ALLOWED_ORIGINS.includes(origin) || origin.startsWith("chrome-extension://");
}

function handleCorsSim(method, origin = "") {
  if (method === "OPTIONS") {
    if (origin && !isAllowedOrigin(origin)) {
      return { status: 403, headers: { Vary: "Origin" }, body: { error: "Origin not allowed by CORS policy" } };
    }
    const headers = {
      Vary: "Origin",
      "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
      "Access-Control-Allow-Methods": "POST, GET, OPTIONS, DELETE, PUT"
    };
    if (isAllowedOrigin(origin)) headers["Access-Control-Allow-Origin"] = origin;
    return { status: 204, headers, body: "ok" };
  }
  return null;
}

async function simulateStartEmailOAuthEdge(req, env = {}) {
  const corsRes = handleCorsSim(req.method, req.headers?.Origin || req.headers?.origin || "");
  if (corsRes) return corsRes;

  const authHeader = req.headers?.Authorization || req.headers?.authorization || "";
  if (!authHeader.startsWith("Bearer ")) {
    return { status: 401, body: { error: "Unauthorized: Active user session required to connect email account" } };
  }
  const token = authHeader.slice(7).trim();
  if (!token || token === "expired_jwt" || token === "invalid_jwt") {
    return { status: 401, body: { error: "Unauthorized: Invalid or expired JWT" } };
  }

  const { provider, redirectUri } = req.body || {};
  if (!provider || !["gmail", "outlook"].includes(provider)) {
    return { status: 400, body: { error: "Unsupported provider. Must be 'gmail' or 'outlook'" } };
  }

  const allowedRedirects = [...ALLOWED_ORIGINS, "chrome-extension://", "https://scamshield.local"];
  let parsedRedirect;
  try {
    parsedRedirect = new URL(redirectUri);
  } catch {
    return { status: 400, body: { error: "Malformed redirectUri parameter" } };
  }
  const redirectAllowed = allowedRedirects.some((a) =>
    a.startsWith("chrome-extension://") ? redirectUri.startsWith(a) : new URL(a).origin === parsedRedirect.origin
  );
  if (!redirectAllowed) {
    return { status: 400, body: { error: "Invalid redirect URI: Origin is not in the allowlist" } };
  }

  const clientId = provider === "gmail" ? env.GOOGLE_CLIENT_ID : env.MICROSOFT_CLIENT_ID;
  if (!clientId) {
    return {
      status: 503,
      body: {
        configured: false,
        error: `OAuth credentials for ${provider.toUpperCase()} are not yet configured on the server.`
      }
    };
  }

  const state = `${provider}:${Date.now()}:${crypto.randomBytes(12).toString("hex")}`;
  const verifier = crypto.randomBytes(16).toString("hex");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");

  let authUrl = "";
  if (provider === "gmail") {
    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/userinfo.email openid",
      access_type: "offline",
      prompt: "consent",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256"
    });
    authUrl = `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
  } else {
    const tenant = env.MICROSOFT_TENANT_ID || "common";
    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "https://graph.microsoft.com/Mail.Read offline_access User.Read openid email",
      response_mode: "query",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
      prompt: "consent"
    });
    authUrl = `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/authorize?${params.toString()}`;
  }

  return { status: 200, body: { configured: true, authUrl, provider, state } };
}

// ---------------------------------------------------------------------------
// 2. Frontend OAuth Helper Contract Simulation (matching dashboard/src/lib/oauthHelper.ts)
// ---------------------------------------------------------------------------
function sanitizeOAuthDiagnostic(raw) {
  const str = raw instanceof Error ? raw.message : String(raw || "Unknown error");
  return str
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED]")
    .replace(/eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*/g, "[REDACTED_JWT]")
    .slice(0, 300);
}

async function initiateOAuthContract({ provider, redirectUri, supabaseClient, localClient, isLiveConfigured }) {
  if (!isLiveConfigured) {
    const res = await localClient.functions.invoke("start-email-oauth", { body: { provider, redirectUri } });
    return res.data;
  }

  const sess = await supabaseClient.auth.getSession();
  const accessToken = sess?.data?.session?.access_token;
  if (!accessToken) {
    const localSess = await localClient.auth.getSession();
    if (localSess?.data?.session?.user) {
      const err = new Error("SESSION_MODE_MISMATCH: Local offline session active.");
      err.category = "SESSION_MODE_MISMATCH";
      throw err;
    }
    const err = new Error("UNAUTHORIZED: Active user session required.");
    err.category = "UNAUTHORIZED";
    throw err;
  }

  const res = await supabaseClient.functions.invoke("start-email-oauth", {
    body: { provider, redirectUri },
    headers: { Authorization: `Bearer ${accessToken}` }
  });

  if (res?.error) {
    const msg = String(res.error.message || "");
    if (res.error.name === "FunctionsFetchError" || msg.includes("Failed to send a request to the Edge Function")) {
      const err = new Error("NETWORK_OR_UNAVAILABLE: Unable to reach 'start-email-oauth'.");
      err.category = "NETWORK_OR_UNAVAILABLE";
      throw err;
    }
    const status = res.error.context?.status;
    let serverErr = msg;
    if (typeof res.error.context?.json === "function") {
      const body = await res.error.context.json().catch(() => ({}));
      if (body?.error) serverErr = body.error;
    }
    if (status === 401) {
      const err = new Error(`UNAUTHORIZED (HTTP 401): ${sanitizeOAuthDiagnostic(serverErr)}`);
      err.category = "UNAUTHORIZED";
      throw err;
    }
    if (status === 503) {
      return { configured: false, provider, error: serverErr };
    }
    if (status === 400) {
      const err = new Error(`INVALID_REQUEST (HTTP 400): ${sanitizeOAuthDiagnostic(serverErr)}`);
      err.category = "INVALID_REQUEST";
      throw err;
    }
    const err = new Error(`RUNTIME_ERROR (HTTP ${status || 500}): ${sanitizeOAuthDiagnostic(serverErr)}`);
    err.category = "RUNTIME_ERROR";
    throw err;
  }

  const authUrl = res?.data?.authUrl;
  const parsed = new URL(authUrl);
  const expectedHost = provider === "gmail" ? "accounts.google.com" : "login.microsoftonline.com";
  if (parsed.protocol !== "https:" || parsed.hostname !== expectedHost || !res?.data?.state) {
    const err = new Error("INVALID_RESPONSE: Invalid authorization URL or missing state.");
    err.category = "INVALID_RESPONSE";
    throw err;
  }
  return res.data;
}

// ---------------------------------------------------------------------------
// Tests: Edge Function Invocation & Diagnostics
// ---------------------------------------------------------------------------
test("Edge-01: Invokes start-email-oauth with correct function name, body, and Bearer JWT", async () => {
  let captured = null;
  const mockSupabase = {
    auth: { getSession: async () => ({ data: { session: { access_token: "valid_jwt_abc" } } }) },
    functions: {
      invoke: async (name, opts) => {
        captured = { name, opts };
        const edgeRes = await simulateStartEmailOAuthEdge(
          { method: "POST", headers: opts.headers, body: opts.body },
          { GOOGLE_CLIENT_ID: "google-cid-123" }
        );
        return { data: edgeRes.body, error: null };
      }
    }
  };
  const mockLocal = { auth: { getSession: async () => ({ data: { session: null } }) } };

  const result = await initiateOAuthContract({
    provider: "gmail",
    redirectUri: "http://localhost:5173/",
    supabaseClient: mockSupabase,
    localClient: mockLocal,
    isLiveConfigured: true
  });

  assert.equal(captured.name, "start-email-oauth");
  assert.deepEqual(captured.opts.body, { provider: "gmail", redirectUri: "http://localhost:5173/" });
  assert.equal(captured.opts.headers.Authorization, "Bearer valid_jwt_abc");
  assert.equal(result.configured, true);
  assert.ok(result.authUrl.startsWith("https://accounts.google.com/o/oauth2/v2/auth?"));
});

test("Edge-02: Missing session and local-mode mismatch are rejected without bypassing JWT auth", async () => {
  const noSessionSupabase = { auth: { getSession: async () => ({ data: { session: null } }) } };

  await assert.rejects(
    () => initiateOAuthContract({
      provider: "gmail",
      redirectUri: "http://localhost:5173/",
      supabaseClient: noSessionSupabase,
      localClient: { auth: { getSession: async () => ({ data: { session: null } }) } },
      isLiveConfigured: true
    }),
    (err) => err.category === "UNAUTHORIZED"
  );

  await assert.rejects(
    () => initiateOAuthContract({
      provider: "outlook",
      redirectUri: "http://localhost:5173/",
      supabaseClient: noSessionSupabase,
      localClient: { auth: { getSession: async () => ({ data: { session: { user: { id: "local_1" } } } }) } },
      isLiveConfigured: true
    }),
    (err) => err.category === "SESSION_MODE_MISMATCH"
  );
});

test("Edge-03: Expired/invalid JWT returns HTTP 401 and is classified as UNAUTHORIZED", async () => {
  const mockSupabase = {
    auth: { getSession: async () => ({ data: { session: { access_token: "expired_jwt" } } }) },
    functions: {
      invoke: async (_name, opts) => {
        const edgeRes = await simulateStartEmailOAuthEdge(
          { method: "POST", headers: opts.headers, body: opts.body },
          { GOOGLE_CLIENT_ID: "google-cid-123" }
        );
        return {
          data: null,
          error: {
            message: "Edge Function returned a non-2xx status code",
            context: { status: edgeRes.status, json: async () => edgeRes.body }
          }
        };
      }
    }
  };

  await assert.rejects(
    () => initiateOAuthContract({
      provider: "gmail",
      redirectUri: "http://localhost:5173/",
      supabaseClient: mockSupabase,
      localClient: { auth: { getSession: async () => ({ data: { session: null } }) } },
      isLiveConfigured: true
    }),
    (err) => err.category === "UNAUTHORIZED" && err.message.includes("HTTP 401")
  );
});

test("Edge-04: Network failure / FunctionsFetchError is classified as NETWORK_OR_UNAVAILABLE", async () => {
  const mockSupabase = {
    auth: { getSession: async () => ({ data: { session: { access_token: "valid_jwt" } } }) },
    functions: {
      invoke: async () => ({
        data: null,
        error: { name: "FunctionsFetchError", message: "Failed to send a request to the Edge Function" }
      })
    }
  };

  await assert.rejects(
    () => initiateOAuthContract({
      provider: "outlook",
      redirectUri: "http://localhost:5173/",
      supabaseClient: mockSupabase,
      localClient: { auth: { getSession: async () => ({ data: { session: null } }) } },
      isLiveConfigured: true
    }),
    (err) => err.category === "NETWORK_OR_UNAVAILABLE"
  );
});

test("Edge-05: Runtime error (500) and invalid response structure are caught and sanitized", async () => {
  const runtimeErrSupabase = {
    auth: { getSession: async () => ({ data: { session: { access_token: "valid_jwt" } } }) },
    functions: {
      invoke: async () => ({
        data: null,
        error: {
          message: "Non-2xx",
          context: { status: 500, json: async () => ({ error: "DB failure with Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig" }) }
        }
      })
    }
  };

  await assert.rejects(
    () => initiateOAuthContract({
      provider: "gmail",
      redirectUri: "http://localhost:5173/",
      supabaseClient: runtimeErrSupabase,
      localClient: { auth: { getSession: async () => ({ data: { session: null } }) } },
      isLiveConfigured: true
    }),
    (err) => err.category === "RUNTIME_ERROR" && !err.message.includes("eyJhbGci") && err.message.includes("[REDACTED]")
  );

  const badUrlSupabase = {
    auth: { getSession: async () => ({ data: { session: { access_token: "valid_jwt" } } }) },
    functions: {
      invoke: async () => ({ data: { configured: true, authUrl: "https://evil.example.com/phish", state: "s1" }, error: null })
    }
  };

  await assert.rejects(
    () => initiateOAuthContract({
      provider: "gmail",
      redirectUri: "http://localhost:5173/",
      supabaseClient: badUrlSupabase,
      localClient: { auth: { getSession: async () => ({ data: { session: null } }) } },
      isLiveConfigured: true
    }),
    (err) => err.category === "INVALID_RESPONSE"
  );
});

// ---------------------------------------------------------------------------
// Tests: Gmail & Microsoft Outlook Initiation
// ---------------------------------------------------------------------------
test("Gmail-01: Constructs valid Google PKCE authorization URL with read-only scopes", async () => {
  const res = await simulateStartEmailOAuthEdge(
    {
      method: "POST",
      headers: { Authorization: "Bearer valid_jwt" },
      body: { provider: "gmail", redirectUri: "http://localhost:5173/" }
    },
    { GOOGLE_CLIENT_ID: "407564378660-test.apps.googleusercontent.com" }
  );

  assert.equal(res.status, 200);
  const url = new URL(res.body.authUrl);
  assert.equal(url.origin, "https://accounts.google.com");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.ok(url.searchParams.get("scope").includes("gmail.readonly"));
  assert.ok(res.body.state.startsWith("gmail:"));
});

test("Gmail-02: Missing Google client config returns 503 and invalid redirectUri returns 400", async () => {
  const unconf = await simulateStartEmailOAuthEdge(
    { method: "POST", headers: { Authorization: "Bearer valid_jwt" }, body: { provider: "gmail", redirectUri: "http://localhost:5173/" } },
    {}
  );
  assert.equal(unconf.status, 503);
  assert.equal(unconf.body.configured, false);

  const badRedirect = await simulateStartEmailOAuthEdge(
    { method: "POST", headers: { Authorization: "Bearer valid_jwt" }, body: { provider: "gmail", redirectUri: "https://attacker.evil/cb" } },
    { GOOGLE_CLIENT_ID: "cid" }
  );
  assert.equal(badRedirect.status, 400);
});

test("Outlook-01: Constructs valid Microsoft Entra PKCE authorization URL with Mail.Read scope", async () => {
  const res = await simulateStartEmailOAuthEdge(
    {
      method: "POST",
      headers: { Authorization: "Bearer valid_jwt" },
      body: { provider: "outlook", redirectUri: "http://localhost:5173/" }
    },
    { MICROSOFT_CLIENT_ID: "ms-client-id-123", MICROSOFT_TENANT_ID: "common" }
  );

  assert.equal(res.status, 200);
  const url = new URL(res.body.authUrl);
  assert.equal(url.origin, "https://login.microsoftonline.com");
  assert.ok(url.pathname.includes("/common/oauth2/v2.0/authorize"));
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.ok(url.searchParams.get("scope").includes("Mail.Read"));
  assert.ok(res.body.state.startsWith("outlook:"));
});

test("Outlook-02: Missing Microsoft config returns 503 and invalid redirectUri returns 400", async () => {
  const unconf = await simulateStartEmailOAuthEdge(
    { method: "POST", headers: { Authorization: "Bearer valid_jwt" }, body: { provider: "outlook", redirectUri: "http://localhost:5173/" } },
    {}
  );
  assert.equal(unconf.status, 503);
  assert.equal(unconf.body.configured, false);

  const badRedirect = await simulateStartEmailOAuthEdge(
    { method: "POST", headers: { Authorization: "Bearer valid_jwt" }, body: { provider: "outlook", redirectUri: "javascript:alert(1)" } },
    { MICROSOFT_CLIENT_ID: "ms-cid" }
  );
  assert.equal(badRedirect.status, 400);
});

// ---------------------------------------------------------------------------
// Tests: CORS & Security Controls
// ---------------------------------------------------------------------------
test("CORS-01: Allows valid dev & extension origins on OPTIONS preflight and rejects arbitrary origins", async () => {
  const validPreflight = handleCorsSim("OPTIONS", "http://localhost:5173");
  assert.equal(validPreflight.status, 204);
  assert.equal(validPreflight.headers["Access-Control-Allow-Origin"], "http://localhost:5173");

  const port3000Preflight = handleCorsSim("OPTIONS", "http://localhost:3000");
  assert.equal(port3000Preflight.status, 204);
  assert.equal(port3000Preflight.headers["Access-Control-Allow-Origin"], "http://localhost:3000");

  const extPreflight = handleCorsSim("OPTIONS", "chrome-extension://abcdefghijklmnop");
  assert.equal(extPreflight.status, 204);

  const evilPreflight = handleCorsSim("OPTIONS", "https://evil-phishing.example");
  assert.equal(evilPreflight.status, 403);
  assert.equal(evilPreflight.headers["Access-Control-Allow-Origin"], undefined);

  // Valid origin does NOT bypass JWT authentication on POST
  const unauthPost = await simulateStartEmailOAuthEdge(
    { method: "POST", headers: { Origin: "http://localhost:5173" }, body: { provider: "gmail", redirectUri: "http://localhost:5173/" } },
    { GOOGLE_CLIENT_ID: "cid" }
  );
  assert.equal(unauthPost.status, 401);
});

test("Source-01: EmailConnections.tsx & oauthHelper.ts wire OAuth initiation cleanly", () => {
  const connSrc = fs.readFileSync(path.join(__dirname, "..", "dashboard", "src", "components", "EmailConnections.tsx"), "utf8");
  const helperSrc = fs.readFileSync(path.join(__dirname, "..", "dashboard", "src", "lib", "oauthHelper.ts"), "utf8");

  assert.ok(connSrc.includes("initiateEmailOAuth("), "EmailConnections.tsx must use initiateEmailOAuth");
  assert.ok(helperSrc.includes("Authorization: `Bearer ${accessToken}`"), "oauthHelper.ts must transmit Bearer JWT");
  assert.ok(helperSrc.includes("NETWORK_OR_UNAVAILABLE"), "oauthHelper.ts must classify network/preflight failures");
});
