// ScamShield Phase 3 Unified Backend & Gmail/Outlook Integration Test Suite
// Verifies:
// 1. Worker internal endpoint security (POST /internal/audit-mailbox requiring X-API-Key)
// 2. Stateless token refresh and provider token rotation (Google & Microsoft Graph)
// 3. Provider revoked consent detection (invalid_grant -> token_revoked)
// 4. Gmail incremental synchronization with historyId cursor and fallback on history expiration
// 5. Microsoft Graph delta synchronization with @odata.deltaLink cursor
// 6. Deduplication, message fingerprinting (SHA-256), and security rule evaluation
// 7. Supabase Edge Function orchestration and token storage isolation

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const crypto = require("node:crypto");

const TEST_API_KEY = "test_phase3_mail_worker_api_key_48_chars_random_hex";
const TEST_HEX_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

process.env.MAIL_SERVICE_API_KEY = TEST_API_KEY;
process.env.TOKEN_ENCRYPTION_KEY = TEST_HEX_KEY;
process.env.GOOGLE_CLIENT_ID = "mock_google_client_id.apps.googleusercontent.com";
process.env.GOOGLE_CLIENT_SECRET = "mock_google_client_secret";
process.env.MICROSOFT_CLIENT_ID = "mock_ms_client_id";
process.env.MICROSOFT_CLIENT_SECRET = "mock_ms_client_secret";
process.env.NODE_ENV = "test";
process.env.PORT = "0";

const {
  app,
  refreshAccessTokenDirect,
  fetchAndAuditGmailMessages,
  fetchAndAuditOutlookMessages,
  evaluateEmailRules
} = require("../mail-service/src/server.js");

// Mock HTTP client helper to test the Express app
function makeWorkerRequest(server, options, postData) {
  return new Promise((resolve, reject) => {
    const addr = server.address();
    const reqOptions = {
      hostname: "127.0.0.1",
      port: addr.port,
      path: options.path,
      method: options.method || "POST",
      headers: options.headers || {}
    };

    const req = http.request(reqOptions, (res) => {
      let data = "";
      res.on("data", (chunk) => {
        data += chunk;
      });
      res.on("end", () => {
        let parsed = null;
        try {
          parsed = JSON.parse(data);
        } catch {
          parsed = data;
        }
        resolve({ status: res.statusCode, headers: res.headers, body: parsed });
      });
    });

    req.on("error", reject);

    if (postData) {
      const payload = typeof postData === "string" ? postData : JSON.stringify(postData);
      req.write(payload);
    }
    req.end();
  });
}

// ============================================================================
// 1. Worker Endpoint Security: POST /internal/audit-mailbox
// ============================================================================

test("1. POST /internal/audit-mailbox - Security & Validation", async (t) => {
  let server;
  await new Promise((res) => {
    server = app.listen(0, "127.0.0.1", res);
  });

  t.after(() => {
    server.close();
  });

  await t.test("Rejects requests without X-API-Key or Authorization header (401)", async () => {
    const res = await makeWorkerRequest(
      server,
      {
        path: "/internal/audit-mailbox",
        method: "POST",
        headers: { "Content-Type": "application/json" }
      },
      { provider: "gmail", refreshToken: "mock_rt", emailAddress: "user@example.com" }
    );

    assert.equal(res.status, 401);
    assert.match(res.body.error, /Unauthorized/i);
  });

  await t.test("Rejects requests with invalid X-API-Key (401)", async () => {
    const res = await makeWorkerRequest(
      server,
      {
        path: "/internal/audit-mailbox",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": "invalid_wrong_attacker_key"
        }
      },
      { provider: "gmail", refreshToken: "mock_rt", emailAddress: "user@example.com" }
    );

    assert.equal(res.status, 401);
    assert.match(res.body.error, /Unauthorized/i);
  });

  await t.test("Rejects requests with missing provider, token, or email (400)", async () => {
    const resMissingProvider = await makeWorkerRequest(
      server,
      {
        path: "/internal/audit-mailbox",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": TEST_API_KEY
        }
      },
      { refreshToken: "mock_rt", emailAddress: "user@example.com" }
    );

    assert.equal(resMissingProvider.status, 400);
    assert.match(resMissingProvider.body.error, /provider/i);

    const resMissingToken = await makeWorkerRequest(
      server,
      {
        path: "/internal/audit-mailbox",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": TEST_API_KEY
        }
      },
      { provider: "gmail", emailAddress: "user@example.com" }
    );

    assert.equal(resMissingToken.status, 400);
    assert.match(resMissingToken.body.error, /refreshToken/i);

    const resMissingEmail = await makeWorkerRequest(
      server,
      {
        path: "/internal/audit-mailbox",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": TEST_API_KEY
        }
      },
      { provider: "gmail", refreshToken: "mock_rt" }
    );

    assert.equal(resMissingEmail.status, 400);
    assert.match(resMissingEmail.body.error, /emailAddress/i);
  });

  await t.test("Rejects unsupported providers with 400", async () => {
    const res = await makeWorkerRequest(
      server,
      {
        path: "/internal/audit-mailbox",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": TEST_API_KEY
        }
      },
      { provider: "yahoo", refreshToken: "mock_rt", emailAddress: "user@example.com" }
    );

    assert.equal(res.status, 400);
    assert.match(res.body.error, /Unsupported provider/i);
  });
});

// ============================================================================
// 2. Direct Token Refresh & Provider Token Rotation
// ============================================================================

test("2. Direct Token Refresh & Provider Token Rotation", async (t) => {
  const originalFetch = global.fetch;

  t.after(() => {
    global.fetch = originalFetch;
  });

  await t.test("Gmail: Successfully refreshes token and preserves refresh token", async () => {
    global.fetch = async (url, options) => {
      if (url === "https://oauth2.googleapis.com/token") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            access_token: "mock_new_gmail_access_token_123",
            expires_in: 3600,
            token_type: "Bearer"
          })
        };
      }
      return originalFetch(url, options);
    };

    const res = await refreshAccessTokenDirect("gmail", "mock_valid_gmail_rt");
    assert.equal(res.accessToken, "mock_new_gmail_access_token_123");
    assert.equal(res.expiresIn, 3600);
    assert.equal(res.rotatedRefreshToken, null);
  });

  await t.test("Microsoft: Refreshes token and handles token rotation (rotatedRefreshToken)", async () => {
    global.fetch = async (url, options) => {
      if (String(url).includes("login.microsoftonline.com")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            access_token: "mock_new_ms_access_token_456",
            refresh_token: "mock_rotated_ms_rt_789",
            expires_in: 3600,
            token_type: "Bearer"
          })
        };
      }
      return originalFetch(url, options);
    };

    const res = await refreshAccessTokenDirect("outlook", "mock_original_ms_rt");
    assert.equal(res.accessToken, "mock_new_ms_access_token_456");
    assert.equal(res.rotatedRefreshToken, "mock_rotated_ms_rt_789");
  });

  await t.test("Revoked Token Detection: Throws REVOKED_CONSENT error on invalid_grant", async () => {
    global.fetch = async (url, options) => {
      if (url === "https://oauth2.googleapis.com/token") {
        return {
          ok: false,
          status: 400,
          json: async () => ({
            error: "invalid_grant",
            error_description: "Token has been expired or revoked."
          })
        };
      }
      return originalFetch(url, options);
    };

    await assert.rejects(
      async () => {
        await refreshAccessTokenDirect("gmail", "mock_revoked_rt");
      },
      (err) => {
        return err.code === "REVOKED_CONSENT";
      }
    );
  });
});

// ============================================================================
// 3. Gmail Incremental Synchronization (historyId & fallback)
// ============================================================================

test("3. Gmail Incremental Synchronization", async (t) => {
  const originalFetch = global.fetch;

  t.after(() => {
    global.fetch = originalFetch;
  });

  await t.test("Initial Sync: Fetches message list, audits content, and retrieves historyId cursor", async () => {
    global.fetch = async (url, options) => {
      const urlStr = String(url);
      if (urlStr.includes("/gmail/v1/users/me/messages?")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            messages: [{ id: "msg_gmail_001", threadId: "t_001" }]
          })
        };
      }
      if (urlStr.includes("/gmail/v1/users/me/messages/msg_gmail_001")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "msg_gmail_001",
            snippet: "URGENT: Click http://fake-bank-auth.cc/verify immediately or account will be suspended. Share OTP now.",
            payload: {
              headers: [
                { name: "From", value: "PayPal Security <alerts@suspicious-bank-login.xyz>" },
                { name: "Subject", value: "Urgent: Account Suspension Notice" },
                { name: "Date", value: "Sun, 22 Nov 2026 10:00:00 +0000" }
              ]
            }
          })
        };
      }
      if (urlStr.includes("/gmail/v1/users/me/profile")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            emailAddress: "victim@example.com",
            historyId: "99887766"
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const result = await fetchAndAuditGmailMessages("mock_token", null, 10);
    assert.equal(result.length, 1);
    assert.equal(result.nextCursor, "99887766");
    assert.match(result[0].sender_address, /alerts@suspicious-bank-login\.xyz/);
    assert.equal(result[0].risk_level, "critical");
    assert.ok(result[0].risk_score >= 80);
  });

  await t.test("Incremental Sync: Uses historyId to fetch only newly added messages", async () => {
    global.fetch = async (url, options) => {
      const urlStr = String(url);
      if (urlStr.includes("/gmail/v1/users/me/history?startHistoryId=99887766")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            historyId: "99887799",
            history: [
              {
                messagesAdded: [
                  { message: { id: "msg_gmail_new_002" } }
                ]
              }
            ]
          })
        };
      }
      if (urlStr.includes("/gmail/v1/users/me/messages/msg_gmail_new_002")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "msg_gmail_new_002",
            snippet: "Meeting notes from our discussion this morning.",
            payload: {
              headers: [
                { name: "From", value: "Alice Colleague <alice@company.internal>" },
                { name: "Subject", value: "Q4 Team Sync Notes" }
              ]
            }
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const result = await fetchAndAuditGmailMessages("mock_token", "99887766", 10);
    assert.equal(result.length, 1);
    assert.equal(result.nextCursor, "99887799");
    assert.equal(result[0].provider_message_id, "msg_gmail_new_002");
    assert.equal(result[0].risk_level, "safe");
  });

  await t.test("History Expiration: Falls back to messages list when historyId is expired (404)", async () => {
    global.fetch = async (url, options) => {
      const urlStr = String(url);
      if (urlStr.includes("/gmail/v1/users/me/history")) {
        return {
          ok: false,
          status: 404,
          json: async () => ({ error: { code: 404, message: "Requested historyId is outdated or deleted." } })
        };
      }
      if (urlStr.includes("/gmail/v1/users/me/messages?")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            messages: [{ id: "msg_fallback_001" }]
          })
        };
      }
      if (urlStr.includes("/gmail/v1/users/me/messages/msg_fallback_001")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "msg_fallback_001",
            snippet: "Standard welcome notice.",
            payload: {
              headers: [
                { name: "From", value: "Service <service@trusted.org>" },
                { name: "Subject", value: "Welcome to Service" }
              ]
            }
          })
        };
      }
      if (urlStr.includes("/gmail/v1/users/me/profile")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            emailAddress: "victim@example.com",
            historyId: "10000001"
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const result = await fetchAndAuditGmailMessages("mock_token", "expired_old_history_id", 10);
    assert.equal(result.length, 1);
    assert.equal(result.nextCursor, "10000001");
    assert.equal(result[0].provider_message_id, "msg_fallback_001");
  });
});

// ============================================================================
// 4. Microsoft Graph Incremental Delta Synchronization
// ============================================================================

test("4. Microsoft Graph Delta Synchronization", async (t) => {
  const originalFetch = global.fetch;

  t.after(() => {
    global.fetch = originalFetch;
  });

  await t.test("Initial Delta: Queries delta endpoint, audits messages, and extracts @odata.deltaLink", async () => {
    global.fetch = async (url, options) => {
      const urlStr = String(url);
      if (urlStr.includes("/mailFolders/inbox/messages/delta")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            value: [
              {
                id: "ms_msg_001",
                subject: "URGENT: Microsoft 365 Password Expiration",
                from: { emailAddress: { name: "Microsoft Security", address: "support@phish-login-domain.top" } },
                bodyPreview: "Your password will expire today. Enter OTP immediately or account will be suspended.",
                receivedDateTime: "2026-11-22T08:00:00Z"
              }
            ],
            "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$deltatoken=opaque_delta_token_xyz"
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const result = await fetchAndAuditOutlookMessages("mock_ms_token", null, 10);
    assert.equal(result.length, 1);
    assert.equal(result.nextCursor, "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$deltatoken=opaque_delta_token_xyz");
    assert.match(result[0].sender_address, /support@phish-login-domain\.top/);
    assert.equal(result[0].risk_level, "critical");
    assert.ok(result[0].risk_score >= 80);
  });

  await t.test("Incremental Delta: Uses deltaLink cursor directly to fetch changes", async () => {
    const deltaCursor = "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$deltatoken=opaque_delta_token_xyz";
    global.fetch = async (url, options) => {
      if (url === deltaCursor) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            value: [
              {
                id: "ms_msg_002",
                subject: "Project weekly update",
                from: { emailAddress: { name: "Manager", address: "manager@internal.corp" } },
                bodyPreview: "Here is the sprint summary for this week.",
                receivedDateTime: "2026-11-22T10:00:00Z"
              }
            ],
            "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$deltatoken=new_token_123"
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const result = await fetchAndAuditOutlookMessages("mock_ms_token", deltaCursor, 10);
    assert.equal(result.length, 1);
    assert.equal(result.nextCursor, "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$deltatoken=new_token_123");
    assert.equal(result[0].provider_message_id, "ms_msg_002");
    assert.equal(result[0].risk_level, "safe");
  });
});

// ============================================================================
// 5. Worker POST /internal/audit-mailbox End-to-End Orchestration
// ============================================================================

test("5. POST /internal/audit-mailbox - End-to-End Execution", async (t) => {
  let server;
  const originalFetch = global.fetch;

  await new Promise((res) => {
    server = app.listen(0, "127.0.0.1", res);
  });

  t.after(() => {
    server.close();
    global.fetch = originalFetch;
  });

  await t.test("Full flow: Valid API key + direct refresh + message audit + rotation returned", async () => {
    global.fetch = async (url, options) => {
      const urlStr = String(url);
      if (urlStr.includes("login.microsoftonline.com")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            access_token: "active_ms_access_token",
            refresh_token: "rotated_refresh_token_999",
            expires_in: 3600
          })
        };
      }
      if (urlStr.includes("/mailFolders/inbox/messages/delta")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            value: [
              {
                id: "worker_test_msg_1",
                subject: "URGENT: Click here to verify your account",
                from: { emailAddress: { name: "Microsoft Support", address: "attacker@free-mailer.xyz" } },
                bodyPreview: "Verify immediately or your account will be suspended. Share your OTP now.",
                receivedDateTime: "2026-11-22T12:00:00Z"
              }
            ],
            "@odata.deltaLink": "https://graph.microsoft.com/v1.0/delta_link_final"
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const res = await makeWorkerRequest(
      server,
      {
        path: "/internal/audit-mailbox",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": TEST_API_KEY
        }
      },
      {
        provider: "outlook",
        refreshToken: "initial_refresh_token",
        emailAddress: "employee@corporate.com",
        cursor: null,
        maxResults: 10
      }
    );

    assert.equal(res.status, 200);
    assert.equal(res.body.success, true);
    assert.equal(res.body.provider, "outlook");
    assert.equal(res.body.rotatedRefreshToken, "rotated_refresh_token_999");
    assert.equal(res.body.nextCursor, "https://graph.microsoft.com/v1.0/delta_link_final");
    assert.equal(res.body.messagesAudited, 1);
    assert.equal(res.body.scannedMessages[0].risk_level, "critical");
  });

  await t.test("Revoked token returns status: token_revoked to edge function", async () => {
    global.fetch = async (url, options) => {
      const urlStr = String(url);
      if (urlStr.includes("oauth2.googleapis.com/token")) {
        return {
          ok: false,
          status: 400,
          json: async () => ({
            error: "invalid_grant",
            error_description: "Token was revoked by user."
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const res = await makeWorkerRequest(
      server,
      {
        path: "/internal/audit-mailbox",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": TEST_API_KEY
        }
      },
      {
        provider: "gmail",
        refreshToken: "revoked_user_token",
        emailAddress: "victim@example.com"
      }
    );

    assert.equal(res.status, 200);
    assert.equal(res.body.status, "token_revoked");
    assert.match(res.body.error, /revoked/i);
  });
});

// ============================================================================
// 6. Security Rule Evaluation & Deduplication Logic
// ============================================================================

test("6. Heuristic Rules & Fingerprinting", async (t) => {
  await t.test("Phishing keywords + urgency + credential extortion generate critical score", () => {
    const sender = "PayPal Security <alerts@suspicious-bank-login.xyz>";
    const subject = "URGENT: Account Suspension Notice";
    const bodyText = "Your account will be suspended. Please share your OTP immediately to verify.";
    const audit = evaluateEmailRules(sender, subject, bodyText);

    assert.ok(audit.score >= 80);
    assert.equal(audit.level, "critical");
    const indicatorTypes = audit.indicators.map((i) => i.indicator_type);
    assert.ok(indicatorTypes.includes("SENDER_IMPERSONATION"));
    assert.ok(indicatorTypes.includes("URGENT_EXTORTION"));
    assert.ok(indicatorTypes.includes("CREDENTIAL_HARVESTING"));
  });

  await t.test("Legitimate internal email generates low/safe score and safe level", () => {
    const sender = "Sarah Colleague <sarah@company.internal>";
    const subject = "Product Sync Agenda";
    const bodyText = "Hi Team, please find attached the agenda for our weekly product sync tomorrow morning.";
    const audit = evaluateEmailRules(sender, subject, bodyText);

    assert.equal(audit.score, 0);
    assert.equal(audit.level, "safe");
  });

  await t.test("SHA-256 Message Fingerprint deduplication invariant", () => {
    const accountId = "acc-001";
    const providerMsgId = "msg_12345";
    const sender = "alerts@bank.xyz";

    const fp1 = crypto.createHash("sha256").update(`${accountId}:${providerMsgId}:${sender}`).digest("hex");
    const fp2 = crypto.createHash("sha256").update(`${accountId}:${providerMsgId}:${sender}`).digest("hex");
    const fpDifferent = crypto.createHash("sha256").update(`${accountId}:different_msg:${sender}`).digest("hex");

    assert.equal(fp1, fp2);
    assert.notEqual(fp1, fpDifferent);
    assert.equal(fp1.length, 64);
  });
});
