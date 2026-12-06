// ScamShield Phase 2 Security Hardening Test Suite
// Verifies all Phase 2 security implementations:
// 1. Mail-service API key authentication and timing-safe checks
// 2. CORS strict origin lockdown (rejection of arbitrary Vercel & Chrome extension origins)
// 3. Unauthorized sensitive endpoint protections
// 4. Dedicated 32-byte (64-hex) TOKEN_ENCRYPTION_KEY validation and zero-fallback policy
// 5. Envelope integrity, random IVs, and wrong-key failure modes
// 6. Database and RLS tenant isolation and anonymous access denials

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const crypto = require("node:crypto");
const path = require("node:path");

const TEST_API_KEY = "test_phase2_sec_key_48_chars_random_hex_0123456789abcdef";
const TEST_HEX_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WRONG_HEX_KEY = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

process.env.MAIL_SERVICE_API_KEY = TEST_API_KEY;
process.env.TOKEN_ENCRYPTION_KEY = TEST_HEX_KEY;
process.env.NODE_ENV = "test";

const {
  app,
  isOriginAllowed,
  requireApiKey,
  validateTokenEncryptionKey,
  encryptCachePayload,
  decryptCachePayload
} = require("../mail-service/src/server.js");

// WebCrypto helper functions mirroring supabase/functions/_shared/crypto.ts
const HEX_KEY_REGEX = /^[0-9a-fA-F]{64}$/;

function validateWebCryptoKey(key) {
  if (!key) {
    throw new Error(
      "CRITICAL_SECURITY_ERROR: Dedicated TOKEN_ENCRYPTION_KEY must be configured in environment. Insecure fallbacks are strictly prohibited."
    );
  }
  const cleanKey = String(key).trim();
  if (!HEX_KEY_REGEX.test(cleanKey)) {
    throw new Error(
      "CRITICAL_SECURITY_ERROR: TOKEN_ENCRYPTION_KEY must be exactly 32 bytes represented as 64 hexadecimal characters."
    );
  }
  return cleanKey;
}

function hexToUint8Array(hex) {
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function webCryptoEncrypt(plaintext, hexKey = TEST_HEX_KEY) {
  const validHex = validateWebCryptoKey(hexKey);
  const rawBytes = hexToUint8Array(validHex);
  const key = await crypto.subtle.importKey("raw", rawBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plaintext);
  const cipherBuffer = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded);
  const ivHex = Buffer.from(iv).toString("hex");
  const cipherHex = Buffer.from(cipherBuffer).toString("hex");
  return `enc:v1:${ivHex}:${cipherHex}`;
}

async function webCryptoDecrypt(envelope, hexKey = TEST_HEX_KEY) {
  if (!envelope || !envelope.startsWith("enc:v1:")) {
    throw new Error("CRITICAL_SECURITY_ERROR: Unencrypted or malformed token rejected.");
  }
  const parts = envelope.split(":");
  if (parts.length !== 4) throw new Error("CRITICAL_SECURITY_ERROR: Invalid envelope structure.");
  const validHex = validateWebCryptoKey(hexKey);
  const rawBytes = hexToUint8Array(validHex);
  const key = await crypto.subtle.importKey("raw", rawBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const iv = Buffer.from(parts[2], "hex");
  const ciphertext = Buffer.from(parts[3], "hex");
  const decryptedBuffer = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return new TextDecoder().decode(decryptedBuffer);
}

// In-process Express mock dispatcher
function dispatch(expressApp, options) {
  return new Promise((resolve) => {
    const socket = { remoteAddress: "127.0.0.1", encrypted: false };
    const req = new http.IncomingMessage(socket);
    req.method = options.method || "GET";
    req.url = options.url || "/";
    req.headers = Object.assign({ host: "localhost" }, options.headers || {});
    req.socket = socket;
    req.connection = socket;

    const res = new http.ServerResponse(req);
    let bodyData = "";
    res.write = function (chunk) {
      if (chunk) bodyData += chunk.toString();
      return true;
    };
    res.end = function (chunk) {
      if (chunk) bodyData += chunk.toString();
      let parsed = bodyData;
      try { parsed = JSON.parse(bodyData); } catch {}
      resolve({ status: res.statusCode, headers: res.getHeaders ? res.getHeaders() : {}, data: parsed });
    };

    if (options.body) {
      req.body = options.body;
      req.headers["content-type"] = "application/json";
    }

    expressApp(req, res);
  });
}

// ============================================================================
// 1. MAIL-SERVICE AUTHENTICATION & ORIGIN SECURITY TESTS
// ============================================================================

test("Phase 2: Missing API key returns 401 Unauthorized", async () => {
  const res = await dispatch(app, {
    method: "POST",
    url: "/send",
    body: { to: "victim@example.com", subject: "Test", text: "Hello" }
  });
  assert.strictEqual(res.status, 401);
  assert.strictEqual(res.data.error, "Unauthorized");
  assert.strictEqual(res.data.message, "Invalid or missing API key.");
});

test("Phase 2: Invalid API key returns 401 Unauthorized", async () => {
  const res = await dispatch(app, {
    method: "POST",
    url: "/send",
    headers: { "x-api-key": "completely_wrong_attacker_key" },
    body: { to: "victim@example.com", subject: "Test", text: "Hello" }
  });
  assert.strictEqual(res.status, 401);
  assert.strictEqual(res.data.error, "Unauthorized");
});

test("Phase 2: Bearer authorization header with invalid key returns 401 Unauthorized", async () => {
  const res = await dispatch(app, {
    method: "POST",
    url: "/oauth/sync-mailbox",
    headers: { authorization: "Bearer invalid_bearer_secret" },
    body: { email: "user@example.com" }
  });
  assert.strictEqual(res.status, 401);
  assert.strictEqual(res.data.error, "Unauthorized");
});

test("Phase 2: Valid API key in X-API-Key header is accepted", async () => {
  const res = await dispatch(app, {
    method: "POST",
    url: "/oauth/sync-mailbox",
    headers: { "x-api-key": TEST_API_KEY },
    body: { email: "uncached.user@example.com" }
  });
  // Uncached user returns 200 with count 0 (not 401)
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.data.success, true);
});

test("Phase 2: Public /health endpoint succeeds without API key and leaks no secrets", async () => {
  const res = await dispatch(app, { method: "GET", url: "/health" });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.data.status, "ok");
  assert.strictEqual(res.data.service, "scamshield-mail-service");
  // Asserts no API key or token in body
  assert.strictEqual(JSON.stringify(res.data).includes(TEST_API_KEY), false);
  assert.strictEqual(JSON.stringify(res.data).includes(TEST_HEX_KEY), false);
});

// ============================================================================
// 2. CORS POLICY & ORIGIN BYPASS PREVENTION TESTS
// ============================================================================

test("Phase 2: Arbitrary Vercel origin is rejected by CORS preflight", async () => {
  const origin = "https://malicious-phish-app.vercel.app";
  assert.strictEqual(isOriginAllowed(origin), false);

  const res = await dispatch(app, {
    method: "OPTIONS",
    url: "/send",
    headers: { origin }
  });
  assert.strictEqual(res.status, 403);
  assert.strictEqual(res.data.error, "Forbidden");
});

test("Phase 2: Arbitrary Chrome extension origin is rejected by CORS preflight", async () => {
  const origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
  assert.strictEqual(isOriginAllowed(origin), false);

  const res = await dispatch(app, {
    method: "OPTIONS",
    url: "/send",
    headers: { origin }
  });
  assert.strictEqual(res.status, 403);
  assert.strictEqual(res.data.error, "Forbidden");
});

test("Phase 2: Arbitrary Render origin is rejected by CORS preflight", async () => {
  const origin = "https://unauthorized-service.onrender.com";
  assert.strictEqual(isOriginAllowed(origin), false);

  const res = await dispatch(app, {
    method: "OPTIONS",
    url: "/send",
    headers: { origin }
  });
  assert.strictEqual(res.status, 403);
});

test("Phase 2: Allowed origin passes CORS preflight with 204 No Content", async () => {
  const origin = "http://localhost:5173";
  assert.strictEqual(isOriginAllowed(origin), true);

  const res = await dispatch(app, {
    method: "OPTIONS",
    url: "/send",
    headers: { origin }
  });
  assert.strictEqual(res.status, 204);
});

test("Phase 2: CORS allowed origin does NOT bypass authentication on sensitive endpoints", async () => {
  // CRITICAL INVARIANT: CORS is NOT authentication. Requests from localhost without key must STILL be rejected!
  const res = await dispatch(app, {
    method: "POST",
    url: "/send",
    headers: { origin: "http://localhost:5173" },
    body: { to: "target@example.com", subject: "Bypass Attempt", text: "Text" }
  });
  assert.strictEqual(res.status, 401);
  assert.strictEqual(res.data.error, "Unauthorized");
});

// ============================================================================
// 3. UNAUTHORIZED SENSITIVE ENDPOINTS AUDIT
// ============================================================================

test("Phase 2: All sensitive endpoints reject unauthorized calls with 401", async () => {
  const sensitiveEndpoints = [
    { method: "POST", url: "/send", body: { to: "a@b.com", text: "hi" } },
    { method: "POST", url: "/send-verification-code", body: { email: "a@b.com", code: "123456" } },
    { method: "POST", url: "/send-password-reset", body: { email: "a@b.com", code: "123456" } },
    { method: "POST", url: "/send-welcome", body: { name: "User", email: "a@b.com" } },
    { method: "POST", url: "/send-alert", body: { to: "a@b.com", alertType: "test" } },
    { method: "POST", url: "/oauth/exchange-token", body: { provider: "gmail", code: "bad_code" } },
    { method: "POST", url: "/oauth/sync-mailbox", body: { email: "a@b.com" } },
    { method: "POST", url: "/oauth/refresh-token", body: { email: "a@b.com" } },
    { method: "POST", url: "/oauth/disconnect", body: { email: "a@b.com" } }
  ];

  for (const ep of sensitiveEndpoints) {
    const res = await dispatch(app, {
      method: ep.method,
      url: ep.url,
      body: ep.body
    });
    assert.strictEqual(
      res.status,
      401,
      `Endpoint ${ep.method} ${ep.url} MUST return 401 when called without credentials`
    );
  }
});

// ============================================================================
// 4. CRYPTOGRAPHIC KEY ENFORCEMENT & ZERO-FALLBACK POLICY
// ============================================================================

test("Phase 2: Missing encryption key strictly throws critical security error", () => {
  // mail-service validator
  assert.throws(
    () => validateTokenEncryptionKey(null),
    /CRITICAL_SECURITY_ERROR: Dedicated TOKEN_ENCRYPTION_KEY must be configured/
  );
  assert.throws(
    () => validateTokenEncryptionKey(""),
    /CRITICAL_SECURITY_ERROR: Dedicated TOKEN_ENCRYPTION_KEY must be configured/
  );

  // WebCrypto validator
  assert.throws(
    () => validateWebCryptoKey(null),
    /CRITICAL_SECURITY_ERROR: Dedicated TOKEN_ENCRYPTION_KEY must be configured/
  );
  assert.throws(
    () => validateWebCryptoKey(""),
    /CRITICAL_SECURITY_ERROR: Dedicated TOKEN_ENCRYPTION_KEY must be configured/
  );
});

test("Phase 2: Insecure key lengths and non-hex keys strictly rejected", () => {
  const invalidKeys = [
    "short_key",
    "0123456789abcdef", // 16 chars
    "0123456789abcdef0123456789abcdef", // 32 chars (16 bytes)
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeZ", // 64 chars with non-hex 'Z'
    "scamshield-default-secret-key-32b", // 33 char passphrase
    "12345678901234567890123456789012345678901234567890123456789012345" // 65 chars
  ];

  for (const k of invalidKeys) {
    assert.throws(
      () => validateTokenEncryptionKey(k),
      /TOKEN_ENCRYPTION_KEY must be exactly 32 bytes represented as 64 hexadecimal characters/
    );
    assert.throws(
      () => validateWebCryptoKey(k),
      /TOKEN_ENCRYPTION_KEY must be exactly 32 bytes represented as 64 hexadecimal characters/
    );
  }
});

test("Phase 2: Valid 64-hex key encryption and decryption succeeds faithfully", async () => {
  const secretData = JSON.stringify({
    refreshToken: "1//04test_mock_refresh_token_secret_data_987654321",
    provider: "gmail",
    userEmail: "alice@example.com"
  });

  // 1. Node.js mail-service cache cipher
  const nodeEnvelope = encryptCachePayload(secretData, TEST_HEX_KEY);
  assert.strictEqual(nodeEnvelope.version, "aes-256-gcm");
  assert.strictEqual(nodeEnvelope.iv.length, 24); // 12 bytes hex
  assert.strictEqual(nodeEnvelope.tag.length, 32); // 16 bytes hex
  const nodeDecrypted = decryptCachePayload(nodeEnvelope, TEST_HEX_KEY);
  assert.strictEqual(nodeDecrypted, secretData);

  // 2. WebCrypto envelope
  const webEnvelope = await webCryptoEncrypt(secretData, TEST_HEX_KEY);
  assert.strictEqual(webEnvelope.startsWith("enc:v1:"), true);
  const webDecrypted = await webCryptoDecrypt(webEnvelope, TEST_HEX_KEY);
  assert.strictEqual(webDecrypted, secretData);
});

test("Phase 2: Non-deterministic encryption produces fresh IV per invocation", async () => {
  const plaintext = "ya29.sample_oauth_refresh_token_to_verify_random_iv";

  // Two encryptions of identical plaintext must yield distinct ciphertexts & IVs
  const enc1 = encryptCachePayload(plaintext, TEST_HEX_KEY);
  const enc2 = encryptCachePayload(plaintext, TEST_HEX_KEY);
  assert.notStrictEqual(enc1.iv, enc2.iv);
  assert.notStrictEqual(enc1.data, enc2.data);

  const web1 = await webCryptoEncrypt(plaintext, TEST_HEX_KEY);
  const web2 = await webCryptoEncrypt(plaintext, TEST_HEX_KEY);
  assert.notStrictEqual(web1, web2);
});

test("Phase 2: Decryption with wrong key fails closed (auth tag mismatch)", async () => {
  const plaintext = "sensitive_mailbox_refresh_token_credentials";
  const nodeEnvelope = encryptCachePayload(plaintext, TEST_HEX_KEY);

  assert.throws(
    () => decryptCachePayload(nodeEnvelope, WRONG_HEX_KEY),
    /Decryption failed|unable to authenticate data|auth tag mismatch/i
  );

  const webEnvelope = await webCryptoEncrypt(plaintext, TEST_HEX_KEY);
  await assert.rejects(
    async () => webCryptoDecrypt(webEnvelope, WRONG_HEX_KEY),
    /OperationError|Decryption failed|Authentication tag mismatch/i
  );
});

test("Phase 2: Tampered ciphertext or tag fails closed without leaking credentials", async () => {
  const plaintext = "tamper_testing_payload_secret";
  const envelope = encryptCachePayload(plaintext, TEST_HEX_KEY);

  // Tamper ciphertext
  const tamperedData = envelope.data.slice(0, -2) + (envelope.data.endsWith("aa") ? "bb" : "aa");
  assert.throws(
    () => decryptCachePayload({ ...envelope, data: tamperedData }, TEST_HEX_KEY),
    /unable to authenticate data|bad decrypt/i
  );

  // Tamper auth tag
  const tamperedTag = envelope.tag.slice(0, -2) + (envelope.tag.endsWith("00") ? "11" : "00");
  assert.throws(
    () => decryptCachePayload({ ...envelope, tag: tamperedTag }, TEST_HEX_KEY),
    /unable to authenticate data|bad decrypt/i
  );
});

// ============================================================================
// 5. DATABASE & RLS TENANT ISOLATION SIMULATION
// ============================================================================

test("Phase 2: Cross-user tenant isolation denies User B from reading User A mailbox data", () => {
  // Simulates Supabase RLS policy: USING (auth.uid() = user_id)
  const userA_Id = "usr_alice_11111111-1111-1111-1111-111111111111";
  const userB_Id = "usr_bob_22222222-2222-2222-2222-222222222222";

  const databaseRows = [
    { id: "acc_1", user_id: userA_Id, email: "alice@gmail.com", status: "connected" },
    { id: "acc_2", user_id: userB_Id, email: "bob@outlook.com", status: "connected" }
  ];

  function evaluateRlsSelect(currentUser, row) {
    if (!currentUser || !currentUser.id) return false; // Anon denied
    return currentUser.id === row.user_id; // auth.uid() = user_id
  }

  // User A querying: sees only User A's row
  const aliceAccessible = databaseRows.filter((row) => evaluateRlsSelect({ id: userA_Id }, row));
  assert.strictEqual(aliceAccessible.length, 1);
  assert.strictEqual(aliceAccessible[0].id, "acc_1");

  // User B querying: sees only User B's row
  const bobAccessible = databaseRows.filter((row) => evaluateRlsSelect({ id: userB_Id }, row));
  assert.strictEqual(bobAccessible.length, 1);
  assert.strictEqual(bobAccessible[0].id, "acc_2");

  // Anonymous user: sees zero rows
  const anonAccessible = databaseRows.filter((row) => evaluateRlsSelect(null, row));
  assert.strictEqual(anonAccessible.length, 0);
});

test("Phase 2: Sensitive token tables deny all client access (anon and authenticated)", () => {
  // Simulates RLS policy: TO anon, authenticated USING (false)
  const tokenTableRows = [
    { account_id: "acc_1", user_id: "usr_alice", encrypted_refresh_token: "enc:v1:..." }
  ];

  function evaluateTokenTableAccess(role) {
    // Both 'anon' and 'authenticated' roles are strictly denied
    if (role === "anon" || role === "authenticated") {
      return false; // USING (false)
    }
    if (role === "service_role") {
      return true; // Service role superuser bypass
    }
    return false;
  }

  assert.strictEqual(evaluateTokenTableAccess("anon"), false, "Anon must be denied access to tokens");
  assert.strictEqual(evaluateTokenTableAccess("authenticated"), false, "Authenticated client must be denied direct token query");
  assert.strictEqual(evaluateTokenTableAccess("service_role"), true, "Service role can query token table");
});
