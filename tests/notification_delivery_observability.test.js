const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(__dirname, "..", relPath), "utf8");
}

function loadEmailSenderWithMocks({ env = {}, fetchImpl, initialRows = [] }) {
  const src = readRepoFile("supabase/functions/_shared/emailSender.ts");
  const rows = initialRows.map((r) => ({ ...r }));
  const warnings = [];

  const supabaseMock = {
    from(table) {
      assert.equal(table, "notification_delivery_log");
      return {
        select() {
          const filters = {};
          const chain = {
            eq(col, val) {
              filters[col] = val;
              return chain;
            },
            async maybeSingle() {
              const found = rows.find(
                (r) =>
                  (filters.user_id === undefined || r.user_id === filters.user_id) &&
                  (filters.deduplication_key === undefined || r.deduplication_key === filters.deduplication_key)
              );
              return { data: found ? { ...found } : null, error: null };
            }
          };
          return chain;
        },
        async upsert(payload) {
          const idx = rows.findIndex(
            (r) => r.user_id === payload.user_id && r.deduplication_key === payload.deduplication_key
          );
          if (idx >= 0) {
            rows[idx] = { ...rows[idx], ...payload };
          } else {
            rows.push({ id: `log_${rows.length + 1}`, created_at: new Date().toISOString(), ...payload });
          }
          return { data: null, error: null };
        }
      };
    }
  };

  const patchedSrc = src
    .replace(/^import\s+\{\s*createClient\s*\}\s+from\s+["'][^"']+["'];?/m, "")
    .replace(/setTimeout\(resolve,\s*attempt\s*\*\s*300\)/g, "setTimeout(resolve, 1)");

  const transpiled = ts.transpileModule(patchedSrc, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022
    }
  }).outputText;

  const mod = { exports: {} };
  const mockConsole = {
    warn: (...args) => warnings.push(args.join(" ")),
    log: () => {},
    info: () => {},
    error: (...args) => warnings.push(args.join(" "))
  };
  const fn = new Function(
    "exports",
    "module",
    "createClient",
    "Deno",
    "fetch",
    "console",
    transpiled
  );
  fn(
    mod.exports,
    mod,
    () => supabaseMock,
    { env: { get: (k) => env[k] || "" } },
    fetchImpl,
    mockConsole
  );

  return { sendTransactionalEmail: mod.exports.sendTransactionalEmail, rows, warnings };
}

test("Config: Missing RESEND_API_KEY fails before provider invocation with 0 attempts", async () => {
  let fetchCalls = 0;
  const { sendTransactionalEmail, rows } = loadEmailSenderWithMocks({
    env: { FROM_EMAIL: "ScamShield <alerts@scamshield.app>" },
    fetchImpl: async () => {
      fetchCalls += 1;
      throw new Error("Should not call fetch");
    }
  });

  const res = await sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Test",
    html: "<p>Test</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "missing_key_1"
  });

  assert.equal(fetchCalls, 0);
  assert.equal(res.success, false);
  assert.equal(res.deliveryStatus, "failed");
  assert.equal(res.attempts, 0);
  assert.equal(res.providerAccepted, false);
  assert.equal(res.deliveryConfirmed, false);
  assert.equal(res.errorCode, "MAIL_CONFIGURATION_MISSING");
  assert.equal(rows[0].attempt_count, 0);
  assert.equal(rows[0].last_error_code, "MAIL_CONFIGURATION_MISSING");
});

test("Config: Missing FROM_EMAIL or invalid sender syntax fails with MAIL_CONFIGURATION_MISSING and 0 attempts", async () => {
  let fetchCalls = 0;
  const missingFrom = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456" },
    fetchImpl: async () => { fetchCalls += 1; }
  });
  const r1 = await missingFrom.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Test",
    html: "<p>Test</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "missing_from_1"
  });
  assert.equal(fetchCalls, 0);
  assert.equal(r1.errorCode, "MAIL_CONFIGURATION_MISSING");
  assert.equal(r1.attempts, 0);

  const badSender = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "invalid-sender-syntax" },
    fetchImpl: async () => { fetchCalls += 1; }
  });
  const r2 = await badSender.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Test",
    html: "<p>Test</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "bad_from_1"
  });
  assert.equal(fetchCalls, 0);
  assert.equal(r2.errorCode, "MAIL_CONFIGURATION_MISSING");
  assert.equal(r2.attempts, 0);
});

test("Config: Invalid recipient and empty email content fail before HTTP call with 0 attempts", async () => {
  let fetchCalls = 0;
  const h = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "alerts@scamshield.app" },
    fetchImpl: async () => { fetchCalls += 1; }
  });

  const badRcpt = await h.sendTransactionalEmail({
    userId: "u1",
    to: "not-an-email",
    subject: "Test",
    html: "<p>Test</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "bad_rcpt_1"
  });
  assert.equal(fetchCalls, 0);
  assert.equal(badRcpt.errorCode, "MAIL_INVALID_RECIPIENT");
  assert.equal(badRcpt.attempts, 0);

  const emptyContent = await h.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Test",
    html: "   ",
    notificationType: "high_risk_alert",
    deduplicationKey: "empty_body_1"
  });
  assert.equal(fetchCalls, 0);
  assert.equal(emptyContent.errorCode, "MAIL_PROVIDER_REJECTED");
  assert.equal(emptyContent.attempts, 0);
});

test("Provider: Successful Resend acceptance sends User-Agent, Idempotency-Key, text/html, and records pending acceptance", async () => {
  let capturedRequest = null;
  const { sendTransactionalEmail, rows } = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "ScamShield <alerts@scamshield.app>" },
    fetchImpl: async (url, init) => {
      capturedRequest = { url, init, body: JSON.parse(init.body) };
      return {
        ok: true,
        status: 200,
        async json() {
          return { id: "resend_msg_42" };
        }
      };
    }
  });

  const res = await sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Alert",
    html: "<p>Alert</p>",
    text: "Alert plain text",
    notificationType: "high_risk_alert",
    deduplicationKey: "ok_alert_1"
  });

  assert.equal(capturedRequest.url, "https://api.resend.com/emails");
  assert.equal(capturedRequest.init.method, "POST");
  assert.equal(capturedRequest.init.headers["Authorization"], "Bearer re_test_secret_123456");
  assert.ok(capturedRequest.init.headers["User-Agent"]);
  assert.equal(capturedRequest.init.headers["Idempotency-Key"], "ok_alert_1");
  assert.equal(capturedRequest.body.from, "ScamShield <alerts@scamshield.app>");
  assert.deepEqual(capturedRequest.body.to, ["user@example.com"]);
  assert.equal(capturedRequest.body.text, "Alert plain text");

  assert.equal(res.success, true);
  assert.equal(res.providerAccepted, true);
  assert.equal(res.deliveryConfirmed, false, "Resend acceptance must not claim confirmed inbox delivery");
  assert.equal(res.deliveryStatus, "pending");
  assert.equal(res.providerHttpStatus, 200);
  assert.equal(res.attempts, 1);
  assert.equal(res.messageId, "resend_msg_42");
  assert.equal(rows[0].delivery_status, "pending");
  assert.equal(rows[0].attempt_count, 1);
  assert.equal(rows[0].provider_message_id, "resend_msg_42");
  assert.equal(rows[0].sent_at, null);
});

test("Provider: 401/403, 400 validation, domain_not_verified, 429 rate limit do not retry and map cleanly", async () => {
  const cases = [
    { status: 401, body: { name: "validation_error", message: "API key is invalid: re_test_secret_123456" }, expectedCode: "MAIL_AUTHENTICATION_FAILED" },
    { status: 403, body: { name: "restricted_api_key", message: "Permission denied" }, expectedCode: "MAIL_AUTHENTICATION_FAILED" },
    { status: 400, body: { name: "validation_error", message: "Missing field" }, expectedCode: "MAIL_PROVIDER_REJECTED" },
    { status: 403, body: { name: "domain_not_verified", message: "Domain is not verified" }, expectedCode: "MAIL_SENDER_NOT_VERIFIED" },
    { status: 429, body: { name: "rate_limit_exceeded", message: "Too many requests" }, expectedCode: "MAIL_RATE_LIMITED" }
  ];

  for (const tc of cases) {
    let fetchCalls = 0;
    const { sendTransactionalEmail, warnings } = loadEmailSenderWithMocks({
      env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "alerts@scamshield.app" },
      fetchImpl: async () => {
        fetchCalls += 1;
        return { ok: false, status: tc.status, async json() { return tc.body; } };
      }
    });

    const res = await sendTransactionalEmail({
      userId: "u1",
      to: "user@example.com",
      subject: "Alert",
      html: "<p>Alert</p>",
      notificationType: "high_risk_alert",
      deduplicationKey: `case_${tc.status}_${tc.expectedCode}`
    });

    assert.equal(fetchCalls, 1, `Permanent error ${tc.expectedCode} must not retry`);
    assert.equal(res.success, false);
    assert.equal(res.errorCode, tc.expectedCode);
    assert.equal(res.providerHttpStatus, tc.status);
    assert.equal(res.attempts, 1);
    assert.ok(!String(res.error || "").includes("re_test_secret_123456"), "Secret must never appear in diagnostic");
    assert.ok(!warnings.join("\n").includes("re_test_secret_123456"), "Secret must never appear in logs");
  }
});

test("Provider: Malformed 200 payload, 5xx server error, network failure, and timeout", async () => {
  // Malformed response (missing id)
  const malformed = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "alerts@scamshield.app" },
    fetchImpl: async () => ({ ok: true, status: 200, async json() { return {}; } })
  });
  const rMal = await malformed.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Alert",
    html: "<p>Alert</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "malformed_1"
  });
  assert.equal(rMal.success, false);
  assert.equal(rMal.errorCode, "MAIL_DELIVERY_UNKNOWN");

  // 503 server error -> retries 3 times -> MAIL_PROVIDER_UNAVAILABLE
  let calls503 = 0;
  const srvErr = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "alerts@scamshield.app" },
    fetchImpl: async () => {
      calls503 += 1;
      return { ok: false, status: 503, async json() { return { name: "internal_error", message: "Service unavailable" }; } };
    }
  });
  const r503 = await srvErr.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Alert",
    html: "<p>Alert</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "srv503_1"
  });
  assert.equal(calls503, 3);
  assert.equal(r503.attempts, 3);
  assert.equal(r503.errorCode, "MAIL_PROVIDER_UNAVAILABLE");

  // Network failure -> retries 3 times -> MAIL_PROVIDER_UNAVAILABLE
  let callsNet = 0;
  const netErr = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "alerts@scamshield.app" },
    fetchImpl: async () => {
      callsNet += 1;
      throw new Error("ECONNRESET");
    }
  });
  const rNet = await netErr.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Alert",
    html: "<p>Alert</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "net_1"
  });
  assert.equal(callsNet, 3);
  assert.equal(rNet.attempts, 3);
  assert.equal(rNet.errorCode, "MAIL_PROVIDER_UNAVAILABLE");

  // Timeout -> retries 3 times -> MAIL_PROVIDER_TIMEOUT
  let callsTo = 0;
  const toErr = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "alerts@scamshield.app" },
    fetchImpl: async () => {
      callsTo += 1;
      const err = new Error("Aborted");
      err.name = "AbortError";
      throw err;
    }
  });
  const rTo = await toErr.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Alert",
    html: "<p>Alert</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "timeout_1"
  });
  assert.equal(callsTo, 3);
  assert.equal(rTo.attempts, 3);
  assert.equal(rTo.errorCode, "MAIL_PROVIDER_TIMEOUT");
});

test("Reliability: Deduplication suppresses pending/delivered rows and accumulates retry attempts", async () => {
  let fetchCalls = 0;
  const h = loadEmailSenderWithMocks({
    env: { RESEND_API_KEY: "re_test_secret_123456", FROM_EMAIL: "alerts@scamshield.app" },
    initialRows: [
      {
        id: "pending_1",
        user_id: "u1",
        notification_type: "weekly_summary",
        deduplication_key: "weekly_pending",
        delivery_status: "pending",
        attempt_count: 1,
        provider_message_id: "msg_pending"
      },
      {
        id: "failed_1",
        user_id: "u1",
        notification_type: "high_risk_alert",
        deduplication_key: "retry_failed",
        delivery_status: "failed",
        attempt_count: 1,
        last_error_code: "MAIL_PROVIDER_UNAVAILABLE"
      }
    ],
    fetchImpl: async () => {
      fetchCalls += 1;
      return { ok: true, status: 200, async json() { return { id: "msg_retried_ok" }; } };
    }
  });

  const sup = await h.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Weekly",
    html: "<p>Weekly</p>",
    notificationType: "weekly_summary",
    deduplicationKey: "weekly_pending"
  });
  assert.equal(fetchCalls, 0);
  assert.equal(sup.deliveryStatus, "suppressed");

  const retried = await h.sendTransactionalEmail({
    userId: "u1",
    to: "user@example.com",
    subject: "Alert",
    html: "<p>Alert</p>",
    notificationType: "high_risk_alert",
    deduplicationKey: "retry_failed"
  });
  assert.equal(fetchCalls, 1);
  assert.equal(retried.attemptCount, 2);
  assert.equal(retried.deliveryStatus, "pending");
  assert.equal(retried.providerAccepted, true);
  assert.equal(retried.deliveryConfirmed, false);
});

test("Regression: Dashboard & process-email-notification distinguish providerAccepted vs deliveryConfirmed", () => {
  const { describeDeliveryErrorCode, summarizeDeliveryFailures } = require("../dashboard/src/lib/notificationDelivery.ts");

  const desc = describeDeliveryErrorCode("MAIL_PROVIDER_TIMEOUT");
  assert.match(desc.explanation, /timeout/i);

  const summary = summarizeDeliveryFailures([
    {
      id: "1",
      user_id: "u1",
      notification_type: "high_risk_alert",
      deduplication_key: "k1",
      delivery_status: "pending",
      attempt_count: 1,
      created_at: "2026-12-08T16:00:00Z",
      sent_at: null
    }
  ]);
  assert.equal(summary.failedCount, 0, "Pending (provider accepted) must not be counted as failed");

  const procFn = readRepoFile("supabase/functions/process-email-notification/index.ts");
  for (const field of ["eventRecorded", "dispatchAttempted", "providerAccepted", "deliveryConfirmed", "failedBeforeDispatch", "providerHttpStatus", "providerErrorCode"]) {
    assert.ok(procFn.includes(field), `process-email-notification must expose ${field}`);
  }
});
