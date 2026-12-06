const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

test("CORS helper uses null body for HTTP 204 preflight responses", () => {
  const corsSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/_shared/cors.ts"), "utf8");
  assert.match(corsSrc, /new Response\(null,\s*\{\s*status:\s*204,\s*headers:\s*corsFor\(req\)\s*\}\)/);
  assert.doesNotMatch(corsSrc, /new Response\("ok",\s*\{\s*status:\s*204/);

  // Verify Node/Fetch Response constructor accepts null with 204
  const res = new Response(null, { status: 204 });
  assert.equal(res.status, 204);
});

test("sync-email-account handles remote worker timeout and direct provider sync", () => {
  const syncSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/sync-email-account/index.ts"), "utf8");
  assert.match(syncSrc, /function isRemoteWorkerConfigured/);
  assert.match(syncSrc, /AbortController/);
  assert.match(syncSrc, /fetchGmailDirect/);
  assert.match(syncSrc, /fetchOutlookDirect/);
  assert.match(syncSrc, /refreshDirectAccessToken/);
  assert.doesNotMatch(syncSrc, /Deno\.env\.get\("MAIL_SERVICE_URL"\)\s*\|\|\s*"http:\/\/localhost:8787"/);
});

test("mail-service fetchAndAuditGmailMessages and fetchAndAuditOutlookMessages throw on provider errors", async () => {
  const serverSrc = fs.readFileSync(path.join(ROOT, "mail-service/src/server.js"), "utf8");
  assert.match(serverSrc, /Gmail API list messages error \(HTTP/);
  assert.match(serverSrc, /Microsoft Graph API error \(HTTP/);

  const { fetchAndAuditGmailMessages, fetchAndAuditOutlookMessages } = require("../mail-service/src/server.js");
  const originalFetch = global.fetch;
  try {
    global.fetch = async () => new Response("Forbidden", { status: 403 });
    await assert.rejects(() => fetchAndAuditGmailMessages("fake-token", null, 5), /Gmail API list messages error \(HTTP 403\)/);
    await assert.rejects(() => fetchAndAuditOutlookMessages("fake-token", null, 5), /Microsoft Graph API error \(HTTP 403\)/);
  } finally {
    global.fetch = originalFetch;
  }
});

test("LocalMockClient rejects mock sync-email-account and filters email_scan_results by user_id", () => {
  const supaSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/lib/supabase.ts"), "utf8");
  assert.doesNotMatch(supaSrc, /mode:\s*"local_mock"/);
  assert.match(supaSrc, /Live mailbox synchronization requires an authenticated Supabase Cloud session/);
  assert.match(supaSrc, /data = data\.filter\(\(row: any\) => row\?\.\[field\] === val\)/);
});

test("EmailProtection syncs cachedScans prop, filters manual_msg_ samples, and exposes retry on sync loadError", () => {
  const epSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/EmailProtection.tsx"), "utf8");
  assert.match(epSrc, /if \(cachedScans\)\s*\{\s*(?:scansRef\.current\s*=\s*cachedScans;\s*)?setScans\(cachedScans\);/);
  assert.match(epSrc, /Synchronization failed/);
  assert.match(epSrc, /emails synchronized yet\./);
  assert.match(epSrc, /!String\(s\.provider_message_id \|\| ""\)\.startsWith\("manual_msg_"\)/);
  assert.match(epSrc, /Boolean\(s\.connected_account_id\)/);
});

test("Node mail-service encryptTokenV1/decryptTokenV1 uses compatible AES-256-GCM enc:v1 envelope and rejects wrong/missing keys", () => {
  const { encryptTokenV1, decryptTokenV1 } = require("../mail-service/src/server.js");
  const keyA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const keyB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

  const cipher = encryptTokenV1("1//0gTestRefreshToken", keyA);
  assert.match(cipher, /^enc:v1:[0-9a-f]{24}:[0-9a-f]+$/);
  assert.equal(decryptTokenV1(cipher, keyA), "1//0gTestRefreshToken");

  assert.throws(() => decryptTokenV1(cipher, keyB), /Authentication tag mismatch or incorrect key/);
  const origKey = process.env.TOKEN_ENCRYPTION_KEY;
  delete process.env.TOKEN_ENCRYPTION_KEY;
  try {
    assert.throws(() => encryptTokenV1("secret"), /TOKEN_ENCRYPTION_KEY must be configured/);
    assert.throws(() => decryptTokenV1(cipher), /TOKEN_ENCRYPTION_KEY must be configured/);
  } finally {
    if (origKey !== undefined) process.env.TOKEN_ENCRYPTION_KEY = origKey;
  }
});
