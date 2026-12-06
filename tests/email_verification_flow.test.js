// Comprehensive Test Suite: ScamShield Email Verification Code Sending & Verification Flow
// Verifies all 13 security, SMTP resilience, rate-limiting, and verification invariants

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const crypto = require("node:crypto");

const { MailerService } = require("../mail-service/src/mailer");
const {
  app,
  mailer,
  verificationChallenges,
  generateSecureOtp,
  hashOtpCode
} = require("../mail-service/src/server");

// Helper to make local HTTP requests to Express app without external network
function requestApp(server, method, path, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { "Content-Type": "application/json", ...headers };
    const payload = body ? JSON.stringify(body) : "";
    if (body) {
      reqHeaders["Content-Length"] = Buffer.byteLength(payload);
    }

    const addr = server.address();
    const port = addr ? addr.port : 8787;

    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method,
        headers: reqHeaders
      },
      (res) => {
        let raw = "";
        res.on("data", (chunk) => {
          raw += chunk;
        });
        res.on("end", () => {
          let json = {};
          try {
            json = JSON.parse(raw);
          } catch {
            json = { raw };
          }
          resolve({ status: res.statusCode, headers: res.headers, body: json });
        });
      }
    );

    req.on("error", reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

// ---------------------------------------------------------------------------
// 1. Successful verification-code email delivery using a mocked SMTP transport
// ---------------------------------------------------------------------------
test("1. Successful verification-code email delivery using a mocked SMTP transport", async () => {
  let sentMailOptions = null;
  const mockTransporter = {
    sendMail: async (options) => {
      sentMailOptions = options;
      return {
        messageId: "<mock-msg-001@scamshield.test>",
        accepted: [options.to],
        rejected: []
      };
    }
  };

  const mailerInstance = new MailerService({ transporter: mockTransporter });
  assert.strictEqual(mailerInstance.isConfigured(), true);

  const res = await mailerInstance.sendMail({
    to: "alice@example.com",
    subject: "[ScamShield] Your Verification Code: 492015",
    html: "<p>Your code is 492015</p>",
    text: "Your code is 492015"
  });

  assert.strictEqual(res.success, true);
  assert.strictEqual(res.messageId, "<mock-msg-001@scamshield.test>");
  assert.deepStrictEqual(res.accepted, ["alice@example.com"]);
  assert.strictEqual(sentMailOptions.to, "alice@example.com");
  assert.ok(sentMailOptions.subject.includes("492015"));
});

// ---------------------------------------------------------------------------
// 2. Missing SMTP configuration
// ---------------------------------------------------------------------------
test("2. Missing SMTP configuration fails closed safely", async () => {
  const unconfiguredMailer = new MailerService({ host: "", user: "", pass: "" });
  unconfiguredMailer.transporter = null;
  assert.strictEqual(unconfiguredMailer.isConfigured(), false);

  const configValidation = unconfiguredMailer.validateSmtpConfig();
  assert.strictEqual(configValidation.valid, false);
  assert.ok(configValidation.issues.includes("Missing SMTP_HOST"));

  await assert.rejects(
    async () => unconfiguredMailer.sendMail({
      to: "bob@example.com",
      subject: "Test",
      html: "<p>Hello</p>"
    }),
    /SMTP transporter is not configured on this server/
  );
});

// ---------------------------------------------------------------------------
// 3. SMTP authentication failure
// ---------------------------------------------------------------------------
test("3. SMTP authentication failure throws sanitized error without exposing credentials", async () => {
  const secretPassword = "super_secret_smtp_app_password_999";
  const mockFailingTransporter = {
    sendMail: async () => {
      const authErr = new Error(`535 5.7.8 Username and Password not accepted with pass ${secretPassword}`);
      authErr.code = "EAUTH";
      authErr.responseCode = 535;
      throw authErr;
    }
  };

  const mailerInstance = new MailerService({
    transporter: mockFailingTransporter,
    pass: secretPassword
  });

  await assert.rejects(
    async () => mailerInstance.sendMail({
      to: "target@example.com",
      subject: "Auth test",
      html: "<p>Test</p>"
    }),
    (err) => {
      assert.ok(err.message.includes("SMTP authentication failed"));
      assert.strictEqual(err.message.includes(secretPassword), false, "Password must never be leaked");
      return true;
    }
  );
});

// ---------------------------------------------------------------------------
// 4. SMTP connection timeout
// ---------------------------------------------------------------------------
test("4. SMTP connection timeout handles unreachable mail server gracefully", async () => {
  const mockTimeoutTransporter = {
    sendMail: async () => {
      const timeoutErr = new Error("Connection timed out after 10000ms greeting timeout");
      timeoutErr.code = "ETIMEDOUT";
      throw timeoutErr;
    }
  };

  const mailerInstance = new MailerService({ transporter: mockTimeoutTransporter });

  await assert.rejects(
    async () => mailerInstance.sendMail({
      to: "timeout@example.com",
      subject: "Timeout test",
      html: "<p>Test</p>"
    }),
    (err) => {
      assert.ok(err.message.includes("SMTP connection timeout"));
      return true;
    }
  );
});

// ---------------------------------------------------------------------------
// 5. Rejected recipient
// ---------------------------------------------------------------------------
test("5. Rejected recipient throws explicit error and never falsely claims success", async () => {
  const mockRejectedTransporter = {
    sendMail: async (opts) => {
      return {
        messageId: "<msg-rej@test>",
        accepted: [],
        rejected: [opts.to]
      };
    }
  };

  const mailerInstance = new MailerService({ transporter: mockRejectedTransporter });

  await assert.rejects(
    async () => mailerInstance.sendMail({
      to: "nonexistent-mailbox@scamshield.test",
      subject: "Bounce test",
      html: "<p>Test</p>"
    }),
    /rejected by the mail server/
  );
});

// ---------------------------------------------------------------------------
// 6. Invalid email input validation
// ---------------------------------------------------------------------------
test("6. Invalid email input is strictly rejected before SMTP invocation", async () => {
  const mailerInstance = new MailerService();

  const invalidEmails = [
    "",
    null,
    undefined,
    "not-an-email",
    "plainaddress",
    "@missingusername.com",
    "username@.com",
    "spaces in@address.com"
  ];

  for (const badEmail of invalidEmails) {
    await assert.rejects(
      async () => mailerInstance.sendMail({
        to: badEmail,
        subject: "Test",
        html: "<p>Hello</p>"
      }),
      /Invalid destination email address/
    );
  }
});

// ---------------------------------------------------------------------------
// 7. Rate-limited requests & 60-second cooldown
// ---------------------------------------------------------------------------
test("7. Rate-limited requests and 60-second OTP resend cooldown are enforced", async () => {
  const testServer = http.createServer(app);
  await new Promise((resolve) => testServer.listen(0, resolve));

  try {
    const cleanEmail = "cooldown-test@example.com";
    const purpose = "recipient_verification";

    // Setup an active mock challenge in verification store
    verificationChallenges.set(`${cleanEmail}:${purpose}`, {
      email: cleanEmail,
      purpose,
      codeHash: "salt:hash",
      salt: "salt",
      expiresAt: Date.now() + 5 * 60 * 1000,
      resendAfter: Date.now() + 45 * 1000, // 45 seconds remaining
      attempts: 0,
      maxAttempts: 5,
      consumed: false
    });

    const res = await requestApp(testServer, "POST", "/verification/request", {}, {
      email: cleanEmail,
      purpose
    });

    assert.strictEqual(res.status, 429);
    assert.ok(res.body.error.includes("Please wait"));
    assert.ok(res.body.retryAfter > 0);
  } finally {
    testServer.close();
  }
});

// ---------------------------------------------------------------------------
// 8. Verification-code expiration
// ---------------------------------------------------------------------------
test("8. Expired verification codes are strictly rejected and invalidated", async () => {
  const testServer = http.createServer(app);
  await new Promise((resolve) => testServer.listen(0, resolve));

  try {
    const cleanEmail = "expired-user@example.com";
    const purpose = "recipient_verification";
    const code = "839201";
    const salt = "test_salt_123";
    const codeHash = `${salt}:${hashOtpCode(code, salt)}`;

    // Store expired challenge
    verificationChallenges.set(`${cleanEmail}:${purpose}`, {
      email: cleanEmail,
      purpose,
      codeHash,
      salt,
      expiresAt: Date.now() - 1000, // Expired 1 second ago
      resendAfter: Date.now() - 60000,
      attempts: 0,
      maxAttempts: 5,
      consumed: false
    });

    const res = await requestApp(testServer, "POST", "/verification/verify", {}, {
      email: cleanEmail,
      code,
      purpose
    });

    assert.strictEqual(res.status, 400);
    assert.ok(res.body.error.includes("expired"));
  } finally {
    testServer.close();
  }
});

// ---------------------------------------------------------------------------
// 9. Incorrect code handling & 5-attempt lockout
// ---------------------------------------------------------------------------
test("9. Incorrect code handling decrements attempts and locks out after 5 failures", async () => {
  const testServer = http.createServer(app);
  await new Promise((resolve) => testServer.listen(0, resolve));

  try {
    const cleanEmail = "brute-force@example.com";
    const purpose = "recipient_verification";
    const correctCode = "654321";
    const salt = "salt_xyz";
    const codeHash = `${salt}:${hashOtpCode(correctCode, salt)}`;

    verificationChallenges.set(`${cleanEmail}:${purpose}`, {
      email: cleanEmail,
      purpose,
      codeHash,
      salt,
      expiresAt: Date.now() + 5 * 60 * 1000,
      resendAfter: Date.now() + 60 * 1000,
      attempts: 0,
      maxAttempts: 5,
      consumed: false
    });

    // 4 wrong attempts
    for (let i = 1; i <= 4; i++) {
      const res = await requestApp(testServer, "POST", "/verification/verify", {}, {
        email: cleanEmail,
        code: "000000",
        purpose
      });
      assert.strictEqual(res.status, 400);
      assert.strictEqual(res.body.remainingAttempts, 5 - i);
    }

    // 5th wrong attempt triggers consumption / lockout
    const res5 = await requestApp(testServer, "POST", "/verification/verify", {}, {
      email: cleanEmail,
      code: "000000",
      purpose
    });
    assert.strictEqual(res5.status, 400);
    assert.strictEqual(res5.body.remainingAttempts, 0);

    // 6th attempt is blocked even with the correct code
    const res6 = await requestApp(testServer, "POST", "/verification/verify", {}, {
      email: cleanEmail,
      code: correctCode,
      purpose
    });
    assert.strictEqual(res6.status, 400); // Already consumed/invalidated
    assert.ok(res6.body.error.includes("already been consumed") || res6.body.error.includes("invalidated"));
  } finally {
    testServer.close();
  }
});

// ---------------------------------------------------------------------------
// 10. Successful verification
// ---------------------------------------------------------------------------
test("10. Successful verification succeeds with correct code and returns verified status", async () => {
  const testServer = http.createServer(app);
  await new Promise((resolve) => testServer.listen(0, resolve));

  try {
    const cleanEmail = "success-user@example.com";
    const purpose = "recipient_verification";
    const correctCode = "729104";
    const salt = "secure_salt_99";
    const codeHash = `${salt}:${hashOtpCode(correctCode, salt)}`;

    verificationChallenges.set(`${cleanEmail}:${purpose}`, {
      email: cleanEmail,
      purpose,
      codeHash,
      salt,
      expiresAt: Date.now() + 5 * 60 * 1000,
      resendAfter: Date.now() + 60 * 1000,
      attempts: 0,
      maxAttempts: 5,
      consumed: false
    });

    const res = await requestApp(testServer, "POST", "/verification/verify", {}, {
      email: cleanEmail,
      code: correctCode,
      purpose
    });

    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.body.success, true);
    assert.strictEqual(res.body.verified, true);
    assert.strictEqual(res.body.email, cleanEmail);
  } finally {
    testServer.close();
  }
});

// ---------------------------------------------------------------------------
// 11. Reusing a verified code (anti-replay invariant)
// ---------------------------------------------------------------------------
test("11. Reusing a verified code is strictly rejected (single-use invariant)", async () => {
  const testServer = http.createServer(app);
  await new Promise((resolve) => testServer.listen(0, resolve));

  try {
    const cleanEmail = "replay-user@example.com";
    const purpose = "recipient_verification";
    const correctCode = "123987";
    const salt = "replay_salt_1";
    const codeHash = `${salt}:${hashOtpCode(correctCode, salt)}`;

    verificationChallenges.set(`${cleanEmail}:${purpose}`, {
      email: cleanEmail,
      purpose,
      codeHash,
      salt,
      expiresAt: Date.now() + 5 * 60 * 1000,
      resendAfter: Date.now() + 60 * 1000,
      attempts: 0,
      maxAttempts: 5,
      consumed: false
    });

    // 1st verification succeeds
    const res1 = await requestApp(testServer, "POST", "/verification/verify", {}, {
      email: cleanEmail,
      code: correctCode,
      purpose
    });
    assert.strictEqual(res1.status, 200);
    assert.strictEqual(res1.body.verified, true);

    // 2nd verification replay fails
    const res2 = await requestApp(testServer, "POST", "/verification/verify", {}, {
      email: cleanEmail,
      code: correctCode,
      purpose
    });
    assert.strictEqual(res2.status, 400);
    assert.ok(res2.body.error.includes("already been consumed"));
  } finally {
    testServer.close();
  }
});

// ---------------------------------------------------------------------------
// 12. Unauthorized requests to sensitive endpoints
// ---------------------------------------------------------------------------
test("12. Unauthorized requests to sensitive administrative endpoints reject with HTTP 401", async () => {
  const testServer = http.createServer(app);
  await new Promise((resolve) => testServer.listen(0, resolve));

  try {
    // Missing API key to /send-verification-code (server-to-server endpoint)
    const res1 = await requestApp(testServer, "POST", "/send-verification-code", {}, {
      email: "victim@example.com",
      code: "999999"
    });
    assert.strictEqual(res1.status, 401);
    assert.strictEqual(res1.body.error, "Unauthorized");

    // Invalid API key
    const res2 = await requestApp(testServer, "POST", "/send-verification-code", { "X-API-Key": "wrong_key" }, {
      email: "victim@example.com",
      code: "999999"
    });
    assert.strictEqual(res2.status, 401);
  } finally {
    testServer.close();
  }
});

// ---------------------------------------------------------------------------
// 13. End-to-end verification request with mocked transporter & zero code leakage
// ---------------------------------------------------------------------------
test("13. Full request flow: dispatches email, generates secure OTP, zero code leakage in response", async () => {
  // Inject mock transporter into server's mailer
  let capturedSubject = "";
  let capturedTo = "";
  const originalTransporter = mailer.transporter;

  mailer.transporter = {
    sendMail: async (opts) => {
      capturedSubject = opts.subject;
      capturedTo = opts.to;
      return {
        messageId: "<full-flow-msg@scamshield.test>",
        accepted: [opts.to],
        rejected: []
      };
    }
  };

  const testServer = http.createServer(app);
  await new Promise((resolve) => testServer.listen(0, resolve));

  try {
    const targetEmail = "deliver-user@example.com";
    const purpose = "recipient_verification";

    // 1. Request verification
    const reqRes = await requestApp(testServer, "POST", "/verification/request", {}, {
      email: targetEmail,
      purpose
    });

    assert.strictEqual(reqRes.status, 200);
    assert.strictEqual(reqRes.body.success, true);
    assert.strictEqual(reqRes.body.code, undefined, "Verification code MUST NOT be in API response");
    assert.ok(reqRes.body.message.includes("dispatched"));

    // Verify email was actually dispatched with subject containing code
    assert.strictEqual(capturedTo, targetEmail);
    assert.ok(capturedSubject.includes("[ScamShield]"));
    const match = capturedSubject.match(/\b(\d{6})\b/);
    assert.ok(match, "Subject should contain the 6-digit code");
    const sentCode = match[1];

    // 2. Verify with the code sent in email
    const verifyRes = await requestApp(testServer, "POST", "/verification/verify", {}, {
      email: targetEmail,
      code: sentCode,
      purpose
    });

    assert.strictEqual(verifyRes.status, 200);
    assert.strictEqual(verifyRes.body.verified, true);
  } finally {
    mailer.transporter = originalTransporter;
    testServer.close();
  }
});
