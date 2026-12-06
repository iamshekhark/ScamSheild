const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

const ROOT = path.join(__dirname, "..");

function transpileTs(relPath) {
  const src = fs.readFileSync(path.join(ROOT, relPath), "utf8");
  return ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  }).outputText;
}

function loadEdgeHandler({ envVars = {}, user = { id: "user-123", email: "a@b.com" }, dbError = null, fetchMock = null } = {}) {
  let capturedHandler = null;
  const origDeno = global.Deno;
  const origFetch = global.fetch;
  global.Deno = {
    env: {
      get: (k) => (k in envVars ? envVars[k] : undefined),
    },
  };
  if (fetchMock) global.fetch = fetchMock;

  const corsMod = { exports: {} };
  new Function("exports", "require", "module", transpileTs("supabase/functions/_shared/cors.ts"))(corsMod.exports, require, corsMod);

  const authMod = { exports: {} };
  new Function("exports", "require", "module", transpileTs("supabase/functions/_shared/authHelper.ts"))(authMod.exports, require, authMod);

  const pvMod = { exports: {} };
  new Function("exports", "require", "module", transpileTs("supabase/functions/_shared/paymentVerificationProviders.ts"))(pvMod.exports, require, pvMod);

  const customRequire = (id) => {
    if (id.includes("std@") && id.includes("http/server")) {
      return { serve: (fn) => { capturedHandler = fn; } };
    }
    if (id.includes("supabase-js")) {
      return {
        createClient: () => ({
          auth: {
            getUser: async (token) => {
              if (token === "valid-jwt" && user) return { data: { user }, error: null };
              return { data: { user: null }, error: { message: "JWT expired" } };
            },
          },
          from: () => ({
            upsert: async () => ({ error: dbError }),
          }),
        }),
      };
    }
    if (id.endsWith("cors.ts")) return corsMod.exports;
    if (id.endsWith("authHelper.ts")) return authMod.exports;
    if (id.endsWith("paymentVerificationProviders.ts")) return pvMod.exports;
    return require(id);
  };

  const fnMod = { exports: {} };
  new Function("exports", "require", "module", transpileTs("supabase/functions/verify-payment-verification/index.ts"))(
    fnMod.exports,
    customRequire,
    fnMod
  );

  return {
    handler: capturedHandler,
    restore: () => {
      global.Deno = origDeno;
      global.fetch = origFetch;
    },
  };
}

const BASE_ENV = {
  SUPABASE_URL: "https://example.supabase.co",
  SUPABASE_SERVICE_ROLE_KEY: "service-role-test",
};

test("6.2 Cases 1-5: Auth success, expired session, missing auth, invalid request, and CORS preflight", async () => {
  const { handler, restore } = loadEdgeHandler({ envVars: BASE_ENV });
  try {
    // 5. CORS preflight (allowed & disallowed)
    const optOk = await handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "OPTIONS",
      headers: { Origin: "http://localhost:5173" },
    }));
    assert.equal(optOk.status, 204);
    assert.equal(optOk.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173");

    const optDeny = await handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example" },
    }));
    assert.equal(optDeny.status, 403);

    // 3. Missing authentication
    const noAuth = await handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "verify_beneficiary", upi_id: "merchant@okaxis" }),
    }));
    assert.equal(noAuth.status, 401);
    const noAuthJson = await noAuth.json();
    assert.equal(noAuthJson.error_code, "AUTH_REQUIRED");

    // 2. Expired session
    const expAuth = await handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer expired-jwt" },
      body: JSON.stringify({ action: "verify_beneficiary", upi_id: "merchant@okaxis" }),
    }));
    assert.equal(expAuth.status, 401);
    assert.equal((await expAuth.json()).error_code, "AUTH_REQUIRED");

    // 4. Invalid request (bad JSON & missing upi_id)
    const badJson = await handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer valid-jwt" },
      body: "{bad",
    }));
    assert.equal(badJson.status, 400);
    assert.equal((await badJson.json()).error_code, "INVALID_REQUEST");

    const missingUpi = await handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer valid-jwt" },
      body: JSON.stringify({ action: "verify_beneficiary" }),
    }));
    assert.equal(missingUpi.status, 400);
    assert.equal((await missingUpi.json()).error_code, "INVALID_REQUEST");

    // 1 & 7. Successful authenticated invocation with missing provider configuration
    const okUnconf = await handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer valid-jwt" },
      body: JSON.stringify({ action: "verify_beneficiary", upi_id: "merchant@okhdfcbank", consent_obtained: true }),
    }));
    assert.equal(okUnconf.status, 200);
    const okJson = await okUnconf.json();
    assert.equal(okJson.provider_configured, false);
    assert.equal(okJson.beneficiary_verification_status, "UNVERIFIED");
    assert.equal(okJson.error_code, "PROVIDER_NOT_CONFIGURED");
  } finally {
    restore();
  }
});

test("6.2 Cases 8-11: Provider timeout, unavailable, DB failure on webhook, and invalid webhook signature", async () => {
  // 8. Provider timeout
  const timeoutCtx = loadEdgeHandler({
    envVars: {
      ...BASE_ENV,
      PAYMENT_VERIFICATION_PROVIDER: "payu",
      PAYU_MERCHANT_KEY: "gtKFFx",
      PAYU_MERCHANT_SALT: "test_salt",
    },
    fetchMock: async () => {
      const e = new Error("aborted");
      e.name = "AbortError";
      throw e;
    },
  });
  try {
    const res = await timeoutCtx.handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer valid-jwt" },
      body: JSON.stringify({ action: "verify_transaction", provider_order_id: "txn_1" }),
    }));
    const j = await res.json();
    assert.equal(res.status, 200);
    assert.equal(j.transaction_status, "UNAVAILABLE");
    assert.equal(j.settlement_status, "UNVERIFIED");
    assert.equal(j.error_code, "PROVIDER_TIMEOUT");
  } finally {
    timeoutCtx.restore();
  }

  // 9. Provider unavailable (503)
  const unavailCtx = loadEdgeHandler({
    envVars: {
      ...BASE_ENV,
      PAYMENT_VERIFICATION_PROVIDER: "payu",
      PAYU_MERCHANT_KEY: "gtKFFx",
      PAYU_MERCHANT_SALT: "test_salt",
    },
    fetchMock: async () => new Response("Service Unavailable", { status: 503 }),
  });
  try {
    const res = await unavailCtx.handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer valid-jwt" },
      body: JSON.stringify({ action: "verify_transaction", provider_order_id: "txn_1" }),
    }));
    const j = await res.json();
    assert.equal(j.transaction_status, "UNAVAILABLE");
    assert.equal(j.error_code, "PAYU_HTTP_503");
  } finally {
    unavailCtx.restore();
  }

  // 10 & 11. Webhook invalid signature + DB failure on valid webhook
  const dbFailCtx = loadEdgeHandler({
    envVars: {
      ...BASE_ENV,
      PAYU_MERCHANT_KEY: "gtKFFx",
      PAYU_MERCHANT_SALT: "payu_salt_123",
    },
    dbError: { message: "connection refused" },
  });
  try {
    const fields = {
      key: "gtKFFx",
      txnid: "txn_wh_1",
      amount: "100.00",
      productinfo: "Test",
      firstname: "User",
      email: "u@example.com",
      status: "success",
      mihpayid: "403993715501",
    };

    // 11. Invalid signature
    const badSig = await dbFailCtx.handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification?action=webhook", {
      method: "POST",
      body: JSON.stringify({ ...fields, hash: "0".repeat(128) }),
    }));
    assert.equal(badSig.status, 401);

    // 10. Database failure on valid webhook
    const revSeq = [
      "payu_salt_123",
      fields.status,
      "", "", "", "", "",
      "", "", "", "", "",
      fields.email,
      fields.firstname,
      fields.productinfo,
      fields.amount,
      fields.txnid,
      fields.key,
    ].join("|");
    const goodHash = crypto.createHash("sha512").update(revSeq).digest("hex");
    const dbErrRes = await dbFailCtx.handler(new Request("https://example.supabase.co/functions/v1/verify-payment-verification?action=webhook", {
      method: "POST",
      body: JSON.stringify({ ...fields, hash: goodHash }),
    }));
    assert.equal(dbErrRes.status, 500);
    assert.equal((await dbErrRes.json()).error_code, "DATABASE_ERROR");
  } finally {
    dbFailCtx.restore();
  }
});

test("6.2 Cases 6 & 12: Dashboard invokes verify-payment-risk cleanly without client secrets", () => {
  const uiSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/PaymentVerification.tsx"), "utf8");
  assert.match(uiSrc, /supabase\.functions\.invoke\("verify-payment-risk"/);
  assert.doesNotMatch(uiSrc, /PAYU_MERCHANT_KEY|PAYU_MERCHANT_SALT/);
});
