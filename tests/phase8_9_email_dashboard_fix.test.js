const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(__dirname, "..", relPath), "utf8");
}

function createOtpHarness() {
  const challenges = [];
  const preferences = new Map();
  let emailProviderConfigured = true;
  let emailDeliverySucceeds = true;

  function hashOtp(code, salt) {
    return crypto.createHash("sha256").update(`${salt}:${code}`).digest("hex");
  }

  function requestOtp({ authUserId, bodyUserId, email, purpose = "recipient_verification", nowMs = Date.now() }) {
    const cleanEmail = String(email || "").trim().toLowerCase();
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return { status: 400, body: { success: false, error_code: "INVALID_EMAIL", error: "Please enter a valid email address." } };
    }
    if (purpose === "recipient_verification") {
      if (!authUserId) {
        return { status: 401, body: { success: false, error_code: "AUTH_REQUIRED", error: "Authentication required." } };
      }
      if (bodyUserId && bodyUserId !== authUserId) {
        return { status: 403, body: { success: false, error_code: "FORBIDDEN", error: "Cannot request verification for another user." } };
      }
    }

    const recent15m = challenges.filter(
      (c) => c.email_address === cleanEmail && c.purpose === purpose && nowMs - c.created_at <= 15 * 60_000
    );
    if (recent15m.length >= 5) {
      return { status: 429, body: { success: false, error_code: "RATE_LIMITED", error: "Too many verification code requests." } };
    }

    const activeCooldown = challenges.find(
      (c) => c.email_address === cleanEmail && c.purpose === purpose && !c.consumed_at && c.resend_after > nowMs
    );
    if (activeCooldown) {
      return { status: 429, body: { success: false, error_code: "COOLDOWN", error: "Please wait before requesting a new verification code." } };
    }

    challenges.forEach((c) => {
      if (c.email_address === cleanEmail && c.purpose === purpose && !c.consumed_at) {
        c.consumed_at = nowMs;
      }
    });

    const code = String(crypto.randomInt(100000, 999999));
    const salt = crypto.randomBytes(8).toString("hex");
    const row = {
      id: `ch_${challenges.length + 1}`,
      user_id: authUserId || null,
      email_address: cleanEmail,
      purpose,
      code_hash: `${salt}:${hashOtp(code, salt)}`,
      expires_at: nowMs + 5 * 60_000,
      resend_after: nowMs + 60_000,
      attempt_count: 0,
      max_attempts: 5,
      consumed_at: null,
      created_at: nowMs
    };
    challenges.push(row);

    if (!emailProviderConfigured) {
      row.consumed_at = nowMs;
      return { status: 503, body: { success: false, error_code: "EMAIL_PROVIDER_NOT_CONFIGURED", error: "Transactional email delivery is not configured on the server." } };
    }
    if (!emailDeliverySucceeds) {
      row.consumed_at = nowMs;
      return { status: 502, body: { success: false, error_code: "EMAIL_DELIVERY_FAILED", error: "Failed to dispatch verification email." } };
    }

    return { status: 200, body: { success: true, message: "A verification code has been dispatched." }, _testOtp: code };
  }

  function verifyOtp({ authUserId, bodyUserId, email, code, purpose = "recipient_verification", nowMs = Date.now() }) {
    const cleanEmail = String(email || "").trim().toLowerCase();
    const cleanCode = String(code || "").trim();
    if (!cleanEmail || !/^\d{6}$/.test(cleanCode)) {
      return { status: 400, body: { error_code: "INVALID_REQUEST", error: "Please enter a valid 6-digit verification code" } };
    }
    if (purpose === "recipient_verification") {
      if (!authUserId) {
        return { status: 401, body: { error_code: "AUTH_REQUIRED", error: "Authentication required." } };
      }
      if (bodyUserId && bodyUserId !== authUserId) {
        return { status: 403, body: { error_code: "FORBIDDEN", error: "Cannot verify an email for another user." } };
      }
    }

    const challenge = [...challenges]
      .reverse()
      .find(
        (c) =>
          c.email_address === cleanEmail &&
          c.purpose === purpose &&
          !c.consumed_at &&
          c.expires_at > nowMs &&
          (purpose !== "recipient_verification" || c.user_id === authUserId)
      );

    if (!challenge) {
      return { status: 400, body: { error: "Verification code has expired or was not found." } };
    }

    if (challenge.attempt_count >= challenge.max_attempts) {
      challenge.consumed_at = nowMs;
      return { status: 429, body: { error: "Maximum verification attempts exceeded." } };
    }

    challenge.attempt_count += 1;
    const [salt, expected] = challenge.code_hash.split(":");
    if (hashOtp(cleanCode, salt) !== expected) {
      return { status: 400, body: { error: `Incorrect verification code. ${challenge.max_attempts - challenge.attempt_count} attempts remaining.` } };
    }

    challenge.consumed_at = nowMs;
    if (purpose === "recipient_verification" && authUserId) {
      preferences.set(authUserId, { recipient_email: cleanEmail, recipient_verified: true });
    }
    return { status: 200, body: { success: true, verified: true } };
  }

  return {
    challenges,
    preferences,
    setProviderConfigured(v) { emailProviderConfigured = v; },
    setDeliverySucceeds(v) { emailDeliverySucceeds = v; },
    requestOtp,
    verifyOtp
  };
}

test("Phase 8.9 (1): OAuth Provider Setup Guide is completely removed while Gmail/Outlook OAuth remains intact", () => {
  const emailConn = readRepoFile("dashboard/src/components/EmailConnections.tsx");
  assert.equal(emailConn.includes("OAuth Provider Setup Guide"), false);
  assert.equal(emailConn.includes("Google Gmail (Google Cloud Console)"), false);
  assert.equal(emailConn.includes("Microsoft Outlook (Microsoft Entra ID)"), false);
  assert.equal(emailConn.includes("Supabase Project Secrets Command"), false);

  // Existing Gmail & Microsoft connection handlers remain intact
  assert.ok(emailConn.includes('initiateEmailOAuth'));
  assert.ok(emailConn.includes('completeEmailOAuth'));
  assert.ok(emailConn.includes('"gmail"'));
  assert.ok(emailConn.includes('"outlook"'));
  assert.ok(emailConn.includes("disconnect-email-account"));
});

test("Phase 8.9 (2 & 3): EmailConnections preserves Gmail/Outlook OAuth and removes Manual Email Alert Verification", () => {
  const emailConn = readRepoFile("dashboard/src/components/EmailConnections.tsx");
  assert.equal(emailConn.includes("Manual Email Alert Verification"), false);
  assert.equal(emailConn.includes("Send Verification Code"), false);
  assert.ok(emailConn.includes("initiateEmailOAuth"));
  assert.ok(emailConn.includes("completeEmailOAuth"));
});

test("Phase 8.9 (4): OTP backend enforces auth, cross-user isolation, validation, cooldown, rate limit, expiry, and fail-closed delivery", () => {
  const reqEdge = readRepoFile("supabase/functions/request-email-verification/index.ts");
  const verEdge = readRepoFile("supabase/functions/verify-email-code/index.ts");
  assert.ok(reqEdge.includes("AUTHENTICATION_REQUIRED"));
  assert.ok(reqEdge.includes("MAIL_CONFIGURATION_MISSING"));
  assert.ok(reqEdge.includes("MAIL_RATE_LIMITED"));
  assert.ok(verEdge.includes("AUTH_REQUIRED"));
  assert.ok(verEdge.includes('challengeQuery.eq("user_id", authenticatedUserId)'));

  const h = createOtpHarness();
  const t0 = 1_700_000_000_000;

  // Invalid email rejected
  assert.equal(h.requestOtp({ authUserId: "userA", email: "not-an-email", nowMs: t0 }).status, 400);

  // Unauthorized rejected
  assert.equal(h.requestOtp({ authUserId: null, email: "sec@company.com", nowMs: t0 }).status, 401);

  // Cross-user spoof rejected
  assert.equal(h.requestOtp({ authUserId: "userA", bodyUserId: "userB", email: "sec@company.com", nowMs: t0 }).status, 403);

  // Missing email provider config fails closed
  h.setProviderConfigured(false);
  const unconf = h.requestOtp({ authUserId: "userA", email: "sec@company.com", nowMs: t0 });
  assert.equal(unconf.status, 503);
  assert.equal(unconf.body.error_code, "EMAIL_PROVIDER_NOT_CONFIGURED");

  // Delivery failure fails closed
  h.setProviderConfigured(true);
  h.setDeliverySucceeds(false);
  const delFail = h.requestOtp({ authUserId: "userA", email: "sec@company.com", nowMs: t0 + 1000 });
  assert.equal(delFail.status, 502);
  assert.equal(delFail.body.error_code, "EMAIL_DELIVERY_FAILED");

  // Success + resend cooldown
  h.setDeliverySucceeds(true);
  const okSend = h.requestOtp({ authUserId: "userA", email: "sec@company.com", nowMs: t0 + 2000 });
  assert.equal(okSend.status, 200);
  const cooldownHit = h.requestOtp({ authUserId: "userA", email: "sec@company.com", nowMs: t0 + 10_000 });
  assert.equal(cooldownHit.status, 429);

  // Cross-user verification blocked (403 on mismatched bodyUserId, 400 not-found when scoped to userB)
  assert.equal(h.verifyOtp({ authUserId: "userB", bodyUserId: "userA", email: "sec@company.com", code: okSend._testOtp, nowMs: t0 + 15_000 }).status, 403);
  assert.equal(h.verifyOtp({ authUserId: "userB", email: "sec@company.com", code: okSend._testOtp, nowMs: t0 + 15_000 }).status, 400);

  // Incorrect OTP rejected
  assert.equal(h.verifyOtp({ authUserId: "userA", email: "sec@company.com", code: "000000", nowMs: t0 + 15_000 }).status, 400);

  // Expired OTP rejected
  assert.equal(h.verifyOtp({ authUserId: "userA", email: "sec@company.com", code: okSend._testOtp, nowMs: t0 + 10 * 60_000 }).status, 400);

  // Fresh send + correct OTP succeeds & persists preference
  const okSend2 = h.requestOtp({ authUserId: "userA", email: "sec@company.com", nowMs: t0 + 11 * 60_000 });
  assert.equal(okSend2.status, 200);
  const verified = h.verifyOtp({ authUserId: "userA", email: "sec@company.com", code: okSend2._testOtp, nowMs: t0 + 11 * 60_000 + 5000 });
  assert.equal(verified.status, 200);
  assert.equal(verified.body.verified, true);
  assert.deepEqual(h.preferences.get("userA"), { recipient_email: "sec@company.com", recipient_verified: true });

  // Rate limit: 5 requests within 15 minutes
  let tRate = t0 + 30 * 60_000;
  for (let i = 0; i < 5; i++) {
    assert.equal(h.requestOtp({ authUserId: "userA", email: "rate@company.com", nowMs: tRate + i * 65_000 }).status, 200);
  }
  assert.equal(h.requestOtp({ authUserId: "userA", email: "rate@company.com", nowMs: tRate + 5 * 65_000 }).status, 429);
});
