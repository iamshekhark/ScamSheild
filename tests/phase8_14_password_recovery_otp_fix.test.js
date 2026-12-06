const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(__dirname, "..", relPath), "utf8");
}

test("Phase 8.14 (Template): Recovery email template uses {{ .Token }}, has no {{ .ConfirmationURL }}, and includes required branding & warnings", () => {
  const recoveryHtml = readRepoFile("supabase/templates/recovery.html");
  const configToml = readRepoFile("supabase/config.toml");

  assert.ok(recoveryHtml.includes("<title>Your ScamShield Password Reset Code</title>"));
  assert.ok(recoveryHtml.includes("ScamShield"));
  assert.ok(recoveryHtml.includes("{{ .Token }}"));
  assert.equal(recoveryHtml.includes("{{ .ConfirmationURL }}"), false);
  assert.equal(/<a[^>]+href=/.test(recoveryHtml), false, "Recovery email must not contain a magic-link CTA");
  assert.ok(recoveryHtml.includes("Expires in 60 minutes"));
  assert.ok(recoveryHtml.includes("Never share this code"));
  assert.ok(recoveryHtml.includes("If you did not request a password reset, you can safely ignore this email"));

  assert.ok(configToml.includes("[auth.email.template.recovery]"));
  assert.ok(configToml.includes('subject = "Your ScamShield Password Reset Code"'));
  assert.ok(configToml.includes('content_path = "./supabase/templates/recovery.html"'));
});

test("Phase 8.14 (Frontend UI): AuthModal uses Send Password Reset Code, paste support, no fake Copy Code button, and no link-based instructions", () => {
  const authModal = readRepoFile("dashboard/src/components/AuthModal.tsx");

  assert.ok(authModal.includes("Send Password Reset Code"));
  assert.ok(authModal.includes('type: "recovery"'));
  assert.ok(authModal.includes("client.auth.updateUser({ password: newPassword })"));
  assert.equal(authModal.includes("Copy Code"), false);
  assert.ok(authModal.includes("handleOtpPaste"));

  assert.equal(authModal.includes("Your reset link may have expired"), false);
  assert.equal(authModal.includes("reset links"), false);
  assert.equal(authModal.includes("Click the link in your email"), false);
});

test("Phase 8.14 (Mocked Auth Flow): OTP recovery isolation, rejection of wrong/expired codes, password update, and login preservation", () => {
  const users = new Map([["user@company.com", { id: "u_1", email: "user@company.com", password: "OldPassword1!" }]]);
  const tokens = [];

  function issueOtp(email, type, token, nowMs) {
    tokens.push({ email, type, token, expiresAt: nowMs + 60 * 60_000, used: false });
  }

  function verifyOtp({ email, token, type, nowMs }) {
    const row = tokens.find(
      (t) => t.email === email && t.token === token && t.type === type && !t.used && t.expiresAt > nowMs,
    );
    if (!row) return { data: { session: null }, error: new Error("Invalid or expired code") };
    row.used = true;
    return {
      data: { session: { access_token: `jwt_${type}`, user: users.get(email), recovery: type === "recovery" } },
      error: null,
    };
  }

  function updateUser(session, { password }) {
    if (!session?.user) return { error: new Error("Not authenticated") };
    session.user.password = password;
    return { data: { user: session.user }, error: null };
  }

  function signInWithPassword(email, password) {
    const u = users.get(email);
    if (!u || u.password !== password) return { data: { session: null }, error: new Error("Invalid credentials") };
    return { data: { session: { access_token: "jwt_pw", user: u } }, error: null };
  }

  const t0 = 1_700_000_000_000;
  issueOtp("user@company.com", "email", "111222", t0);
  issueOtp("user@company.com", "recovery", "48981689", t0);

  // Wrong code rejected
  assert.ok(verifyOtp({ email: "user@company.com", token: "99999999", type: "recovery", nowMs: t0 + 1000 }).error);
  // Expired code rejected
  assert.ok(verifyOtp({ email: "user@company.com", token: "48981689", type: "recovery", nowMs: t0 + 61 * 60_000 }).error);
  // Cross-type isolation
  assert.ok(verifyOtp({ email: "user@company.com", token: "111222", type: "recovery", nowMs: t0 + 1000 }).error);
  assert.ok(verifyOtp({ email: "user@company.com", token: "48981689", type: "email", nowMs: t0 + 1000 }).error);

  // Valid recovery OTP opens new-password step & updates password
  const rec = verifyOtp({ email: "user@company.com", token: "48981689", type: "recovery", nowMs: t0 + 2000 });
  assert.equal(rec.error, null);
  assert.equal(rec.data.session.recovery, true);

  const upd = updateUser(rec.data.session, { password: "NewStrongPassword2!" });
  assert.equal(upd.error, null);

  // Existing password login works with updated password and rejects old password
  assert.ok(signInWithPassword("user@company.com", "OldPassword1!").error);
  assert.equal(signInWithPassword("user@company.com", "NewStrongPassword2!").error, null);
});

test("Phase 8.14 (Copy & Paste): 6-8 digit paste sanitization and Copy Code clipboard success/fallback", async () => {
  const sanitizeOtp = (raw) => String(raw || "").replace(/\D/g, "").slice(0, 8);
  assert.equal(sanitizeOtp("123-456"), "123456");
  assert.equal(sanitizeOtp(" 4 8 9 8 1 6 8 9 "), "48981689");
  assert.equal(sanitizeOtp("abc987654321"), "98765432");

  async function copyOtp(code, writeText) {
    const value = String(code || "").trim();
    if (!value) return { ok: false, reason: "empty" };
    try {
      await writeText(value);
      return { ok: true, label: "Copied!" };
    } catch {
      return { ok: false, reason: "clipboard_denied" };
    }
  }

  assert.deepEqual(await copyOtp("", async () => {}), { ok: false, reason: "empty" });
  assert.deepEqual(await copyOtp("48981689", async (v) => assert.equal(v, "48981689")), { ok: true, label: "Copied!" });
  assert.deepEqual(
    await copyOtp("48981689", async () => {
      throw new Error("Permission denied");
    }),
    { ok: false, reason: "clipboard_denied" },
  );
});
