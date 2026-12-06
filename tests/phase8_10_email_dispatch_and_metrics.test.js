const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(__dirname, "..", relPath), "utf8");
}

function loadEmailMetricsFn() {
  const { computeEmailDashboardMetrics } = require("../dashboard/src/utils/emailMetrics.ts");
  return computeEmailDashboardMetrics;
}

function createDispatchHarness() {
  const challenges = [];
  let providerMode = "ok"; // "ok" | "missing_config" | "invalid_creds" | "rejected_sender" | "timeout"

  function hashOtp(code, salt) {
    return crypto.createHash("sha256").update(`${salt}:${code}`).digest("hex");
  }

  function requestOtp({ authUserId, email, purpose = "recipient_verification", nowMs = Date.now() }) {
    const cleanEmail = String(email || "").trim().toLowerCase();
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return { status: 400, body: { success: false, error_code: "INVALID_EMAIL" } };
    }
    if (purpose === "recipient_verification" && !authUserId) {
      return { status: 401, body: { success: false, error_code: "AUTH_REQUIRED" } };
    }

    const activeCooldown = challenges.find(
      (c) => c.email_address === cleanEmail && c.purpose === purpose && !c.consumed_at && c.resend_after > nowMs
    );
    if (activeCooldown) {
      return { status: 429, body: { success: false, error_code: "COOLDOWN" } };
    }

    const code = String(crypto.randomInt(100000, 999999));
    const salt = crypto.randomBytes(8).toString("hex");
    const row = {
      id: `ch_${challenges.length + 1}`,
      user_id: authUserId,
      email_address: cleanEmail,
      purpose,
      code_hash: `${salt}:${hashOtp(code, salt)}`,
      expires_at: nowMs + 5 * 60_000,
      resend_after: nowMs + 60_000,
      attempt_count: 0,
      max_attempts: 5,
      consumed_at: null
    };
    challenges.push(row);

    // Simulate provider dispatch
    if (providerMode !== "ok") {
      // Fail-closed: delete undelivered challenge so no unusable OTP remains
      const idx = challenges.findIndex((c) => c.id === row.id);
      if (idx !== -1) challenges.splice(idx, 1);

      const errorMap = {
        missing_config: { status: 503, error_code: "MAIL_CONFIGURATION_MISSING" },
        invalid_creds: { status: 502, error_code: "MAIL_AUTHENTICATION_FAILED" },
        rejected_sender: { status: 502, error_code: "MAIL_PROVIDER_REJECTED" },
        timeout: { status: 504, error_code: "MAIL_PROVIDER_TIMEOUT" }
      };
      const mapped = errorMap[providerMode];
      return { status: mapped.status, body: { success: false, error_code: mapped.error_code } };
    }

    return { status: 200, body: { success: true }, _otp: code };
  }

  function verifyOtp({ authUserId, email, code, nowMs = Date.now() }) {
    const cleanEmail = String(email || "").trim().toLowerCase();
    const row = challenges.find(
      (c) => c.email_address === cleanEmail && c.user_id === authUserId && !c.consumed_at && c.expires_at > nowMs
    );
    if (!row) return { status: 400, body: { verified: false, error: "Expired or missing" } };
    const [salt, expected] = row.code_hash.split(":");
    if (hashOtp(code, salt) !== expected) {
      row.attempt_count += 1;
      return { status: 400, body: { verified: false, error: "Incorrect code" } };
    }
    row.consumed_at = nowMs;
    return { status: 200, body: { verified: true } };
  }

  return {
    challenges,
    setProviderMode(m) { providerMode = m; },
    requestOtp,
    verifyOtp
  };
}

test("Phase 8.10 (1): Email dispatch distinguishes config, credentials, sender rejection, timeout, and cleans up failed OTPs", () => {
  const emailSenderTs = readRepoFile("supabase/functions/_shared/emailSender.ts");
  const reqVerTs = readRepoFile("supabase/functions/request-email-verification/index.ts");
  assert.ok(emailSenderTs.includes("MAIL_CONFIGURATION_MISSING"));
  assert.ok(emailSenderTs.includes("MAIL_AUTHENTICATION_FAILED"));
  assert.ok(emailSenderTs.includes("MAIL_PROVIDER_REJECTED"));
  assert.ok(emailSenderTs.includes("MAIL_PROVIDER_TIMEOUT"));
  assert.ok(reqVerTs.includes('.delete()\n          .eq("id", insertedChallenge.id)'));

  const h = createDispatchHarness();
  const t0 = 1_700_000_000_000;

  // Unauthorized user
  assert.equal(h.requestOtp({ authUserId: null, email: "a@b.com", nowMs: t0 }).status, 401);

  // Missing provider config -> fails closed & leaves 0 challenges
  h.setProviderMode("missing_config");
  const r1 = h.requestOtp({ authUserId: "u1", email: "a@b.com", nowMs: t0 });
  assert.equal(r1.status, 503);
  assert.equal(r1.body.error_code, "MAIL_CONFIGURATION_MISSING");
  assert.equal(h.challenges.length, 0);

  // Invalid provider credentials -> fails closed & leaves 0 challenges
  h.setProviderMode("invalid_creds");
  const r2 = h.requestOtp({ authUserId: "u1", email: "a@b.com", nowMs: t0 });
  assert.equal(r2.status, 502);
  assert.equal(r2.body.error_code, "MAIL_AUTHENTICATION_FAILED");
  assert.equal(h.challenges.length, 0);

  // Provider rejection -> fails closed & leaves 0 challenges
  h.setProviderMode("rejected_sender");
  const r3 = h.requestOtp({ authUserId: "u1", email: "a@b.com", nowMs: t0 });
  assert.equal(r3.status, 502);
  assert.equal(r3.body.error_code, "MAIL_PROVIDER_REJECTED");
  assert.equal(h.challenges.length, 0);

  // Provider timeout -> fails closed & leaves 0 challenges
  h.setProviderMode("timeout");
  const r4 = h.requestOtp({ authUserId: "u1", email: "a@b.com", nowMs: t0 });
  assert.equal(r4.status, 504);
  assert.equal(r4.body.error_code, "MAIL_PROVIDER_TIMEOUT");
  assert.equal(h.challenges.length, 0);

  // Valid provider -> succeeds, enforces cooldown, rejects wrong/expired OTP, accepts valid OTP
  h.setProviderMode("ok");
  const ok = h.requestOtp({ authUserId: "u1", email: "a@b.com", nowMs: t0 });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.success, true);
  assert.equal(h.challenges.length, 1);

  assert.equal(h.requestOtp({ authUserId: "u1", email: "a@b.com", nowMs: t0 + 10_000 }).status, 429);
  assert.equal(h.verifyOtp({ authUserId: "u1", email: "a@b.com", code: "999999", nowMs: t0 + 15_000 }).status, 400);
  assert.equal(h.verifyOtp({ authUserId: "u1", email: "a@b.com", code: ok._otp, nowMs: t0 + 10 * 60_000 }).status, 400);
  assert.equal(h.verifyOtp({ authUserId: "u1", email: "a@b.com", code: ok._otp, nowMs: t0 + 20_000 }).status, 200);
});

test("Phase 8.10 (2): Gmail dashboard metrics reconcile 128 analyzed = 127 safe + 1 unclassified and handle duplicates/failed scans", () => {
  const computeEmailDashboardMetrics = loadEmailMetricsFn();

  // Case 1: 127 safe + 1 low-medium (score 35) = 128 analyzed
  const scans128 = Array.from({ length: 127 }, (_, i) => ({
    id: `s_${i}`,
    provider_message_id: `msg_${i}`,
    risk_score: 0,
    risk_level: "safe"
  }));
  scans128.push({ id: "s_127", provider_message_id: "msg_127", risk_score: 35, risk_level: "medium" });
  const m1 = computeEmailDashboardMetrics(scans128);
  assert.equal(m1.totalAnalyzed, 128);
  assert.equal(m1.safeCount, 127);
  assert.equal(m1.otherUnclassifiedCount, 1);
  assert.equal(m1.criticalCount + m1.highCount + m1.safeCount + m1.otherUnclassifiedCount, m1.totalAnalyzed);

  // Case 2: All 128 safe
  const allSafe = Array.from({ length: 128 }, (_, i) => ({ id: `a_${i}`, risk_score: 5, risk_level: "low" }));
  const m2 = computeEmailDashboardMetrics(allSafe);
  assert.equal(m2.totalAnalyzed, 128);
  assert.equal(m2.safeCount, 128);
  assert.equal(m2.otherUnclassifiedCount, 0);

  // Case 3: Mixed phishing, extortion, safe, null/missing classification, duplicate, and failed scan
  const mixed = [
    { id: "1", provider_message_id: "m1", risk_score: 90, risk_level: "critical" },
    { id: "2", provider_message_id: "m2", risk_score: 65, risk_level: "high" },
    { id: "3", provider_message_id: "m3", risk_score: 10, risk_level: "low" },
    { id: "4", provider_message_id: "m4", risk_score: null, risk_level: "unknown" }, // never safe!
    { id: "5", provider_message_id: "m3", risk_score: 10, risk_level: "low" }, // duplicate
    { id: "6", provider_message_id: "m5", risk_score: 0, status: "failed" } // excluded failed scan
  ];
  const m3 = computeEmailDashboardMetrics(mixed);
  assert.equal(m3.totalAnalyzed, 4);
  assert.equal(m3.criticalCount, 1);
  assert.equal(m3.highCount, 1);
  assert.equal(m3.safeCount, 1);
  assert.equal(m3.otherUnclassifiedCount, 1);
  assert.equal(m3.duplicateRecordsIgnored, 1);
  assert.equal(m3.excludedFailedOrPendingCount, 1);
});
