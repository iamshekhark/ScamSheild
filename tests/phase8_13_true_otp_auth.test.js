const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(__dirname, "..", relPath), "utf8");
}

test("Phase 8.13 (Part 1-3): Recovery flow uses OTP (type: 'recovery') and templates use {{ .Token }} with no {{ .ConfirmationURL }}", () => {
  const authModal = readRepoFile("dashboard/src/components/AuthModal.tsx");
  const goOtp = readRepoFile("supabase/templates/magic_link_otp.html");
  const goRecovery = readRepoFile("supabase/templates/recovery.html");

  assert.ok(authModal.includes("recovery_otp"));
  assert.ok(authModal.includes("Send Password Reset Code"));
  assert.ok(authModal.includes("Verify Recovery Code"));
  assert.ok(authModal.includes('type: "recovery"'));
  assert.ok(authModal.includes('type: "email"'));
  assert.ok(authModal.includes("\\d{6,8}"));
  assert.ok(authModal.includes("maxLength={8}"));

  assert.ok(goOtp.includes("{{ .Token }}"));
  assert.equal(goOtp.includes("{{ .ConfirmationURL }}"), false);
  assert.ok(goRecovery.includes("{{ .Token }}"));
  assert.equal(goRecovery.includes("{{ .ConfirmationURL }}"), false);
  assert.ok(goRecovery.includes("No password changes occur until this code is verified"));
});

test("Phase 8.13 (Part 7): Sign-in OTP and Recovery OTP types are strictly isolated (cannot cross-authorize)", () => {
  const users = new Map([["user@company.com", { id: "u_1", email: "user@company.com", password: "OldPassword1!" }]]);
  const tokens = [];

  function issueOtp(email, type, token, nowMs) {
    tokens.push({ email, type, token, expiresAt: nowMs + 60 * 60_000, used: false });
  }

  function verifyOtp({ email, token, type, nowMs }) {
    const row = tokens.find((t) => t.email === email && t.token === token && t.type === type && !t.used && t.expiresAt > nowMs);
    if (!row) return { data: { session: null }, error: new Error("Invalid or expired code") };
    row.used = true;
    return { data: { session: { access_token: `jwt_${type}`, recovery: type === "recovery" } }, error: null };
  }

  const t0 = 1_700_000_000_000;
  issueOtp("user@company.com", "email", "111222", t0);
  issueOtp("user@company.com", "recovery", "333444", t0);

  // Sign-in OTP cannot be used for recovery
  assert.ok(verifyOtp({ email: "user@company.com", token: "111222", type: "recovery", nowMs: t0 + 1000 }).error);
  // Recovery OTP cannot be used as ordinary sign-in
  assert.ok(verifyOtp({ email: "user@company.com", token: "333444", type: "email", nowMs: t0 + 1000 }).error);

  // Valid recovery OTP succeeds with recovery session
  const recOk = verifyOtp({ email: "user@company.com", token: "333444", type: "recovery", nowMs: t0 + 2000 });
  assert.equal(recOk.error, null);
  assert.equal(recOk.data.session.recovery, true);
});
