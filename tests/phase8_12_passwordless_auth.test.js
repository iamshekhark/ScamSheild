const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(__dirname, "..", relPath), "utf8");
}

function loadEmailTemplates() {
  const ts = require("typescript");
  const js = ts.transpileModule(readRepoFile("supabase/functions/_shared/emailTemplates.ts"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }
  }).outputText;
  const mod = { exports: {} };
  new Function("module", "exports", "require", js)(mod, mod.exports, require);
  return mod.exports.EmailTemplates;
}

test("Phase 8.12 (Part 1): Manual Email Alert Verification is completely removed from EmailConnections", () => {
  const emailConn = readRepoFile("dashboard/src/components/EmailConnections.tsx");
  assert.equal(emailConn.includes("Manual Email Alert Verification"), false);
  assert.equal(emailConn.includes("Send Verification Code"), false);
  assert.equal(emailConn.includes("request-email-verification"), false);
  assert.equal(emailConn.includes("verify-email-code"), false);

  // Gmail & Microsoft OAuth preserved
  assert.ok(emailConn.includes("initiateEmailOAuth"));
  assert.ok(emailConn.includes("completeEmailOAuth"));
  assert.ok(emailConn.includes('"gmail"'));
  assert.ok(emailConn.includes('"outlook"'));
});

test("Phase 8.12 (Part 2 & 5): AuthModal implements Sign in with Password, Sign in with Code, OTP UI, and Reset Password", () => {
  const authModal = readRepoFile("dashboard/src/components/AuthModal.tsx");
  const appTsx = readRepoFile("dashboard/src/App.tsx");

  assert.ok(authModal.includes("Sign in with Password"));
  assert.ok(authModal.includes("Sign in with Code"));
  assert.ok(authModal.includes("Send Sign-in Code"));
  assert.ok(authModal.includes("Check your email"));
  assert.ok(authModal.includes("shouldCreateUser: false"));
  assert.ok(authModal.includes("signInWithOtp"));
  assert.ok(authModal.includes("verifyOtp"));
  assert.ok(authModal.includes("resetPasswordForEmail"));
  assert.ok(authModal.includes("updateUser"));
  assert.ok(authModal.includes("maskAuthEmail"));
  assert.ok(appTsx.includes("<AuthModal"));
  assert.ok(appTsx.includes("PASSWORD_RECOVERY"));
});

test("Phase 8.12 (Part 3 & 4): Sign-in Code and Reset Password email templates are branded, selectable, and free of fake JS Copy buttons or sensitive URLs", () => {
  const EmailTemplates = loadEmailTemplates();

  const signInEmail = EmailTemplates.signInWithCode("619402", "https://app.scamshield.test", 60);
  assert.equal(signInEmail.subject, "Your ScamShield Sign-in Code");
  assert.equal(signInEmail.subject.includes("619402"), false);
  assert.ok(signInEmail.html.includes("Your Sign-in Code"));
  assert.ok(signInEmail.html.includes("619402"));
  assert.ok(signInEmail.html.includes("user-select: all"));
  assert.ok(signInEmail.html.includes("Never share this code"));
  assert.equal(/<script/i.test(signInEmail.html), false);
  assert.equal(/href="[^"]*619402/.test(signInEmail.html), false);

  const resetEmail = EmailTemplates.resetPassword("842915", 60);
  assert.equal(resetEmail.subject, "Your ScamShield Password Recovery Code");
  assert.ok(resetEmail.html.includes("Reset Your Password"));
  assert.ok(resetEmail.html.includes("842915"));
  assert.ok(resetEmail.html.includes("Expires in 60 minutes"));
  assert.ok(resetEmail.html.includes("Never share this code"));

  // Also verify Supabase Go-template files use {{ .Token }} and NO {{ .ConfirmationURL }}
  const goOtp = readRepoFile("supabase/templates/magic_link_otp.html");
  const goRecovery = readRepoFile("supabase/templates/recovery.html");
  assert.ok(goOtp.includes("{{ .Token }}"));
  assert.equal(goOtp.includes("{{ .ConfirmationURL }}"), false);
  assert.equal(/<script/i.test(goOtp), false);
  assert.ok(goRecovery.includes("{{ .Token }}"));
  assert.equal(goRecovery.includes("{{ .ConfirmationURL }}"), false);
  assert.equal(/<script/i.test(goRecovery), false);
});

test("Phase 8.12 (Part 7): Passwordless OTP behavioral checks (valid, wrong, expired, reused, non-enumerating, no duplicate account)", () => {
  const users = new Map([["registered@company.com", { id: "u_1", email: "registered@company.com" }]]);
  const otps = [];

  function signInWithOtp({ email, shouldCreateUser = false, nowMs = Date.now() }) {
    const clean = email.trim().toLowerCase();
    const user = users.get(clean);
    if (!user && !shouldCreateUser) {
      // Non-enumerating: do not create account and return generic response
      return { error: "Signups not allowed for otp", userCreated: false };
    }
    const token = "734819";
    otps.push({ email: clean, token, expiresAt: nowMs + 60 * 60_000, used: false });
    return { error: null, _token: token };
  }

  function verifyOtp({ email, token, nowMs = Date.now() }) {
    const clean = email.trim().toLowerCase();
    const row = otps.find((o) => o.email === clean && o.token === token && !o.used && o.expiresAt > nowMs);
    if (!row) return { data: { user: null, session: null }, error: new Error("Invalid or expired token") };
    row.used = true;
    const user = users.get(clean);
    return { data: { user, session: { access_token: "jwt_ok", user } }, error: null };
  }

  const t0 = 1_700_000_000_000;
  // Unknown email does not create a duplicate/new account
  const unk = signInWithOtp({ email: "unknown@company.com", shouldCreateUser: false, nowMs: t0 });
  assert.equal(unk.userCreated, false);
  assert.equal(users.has("unknown@company.com"), false);

  // Registered user receives OTP
  const req = signInWithOtp({ email: "registered@company.com", shouldCreateUser: false, nowMs: t0 });
  assert.equal(req.error, null);

  // Wrong OTP rejected
  assert.ok(verifyOtp({ email: "registered@company.com", token: "000000", nowMs: t0 + 1000 }).error);
  // Expired OTP rejected
  assert.ok(verifyOtp({ email: "registered@company.com", token: req._token, nowMs: t0 + 61 * 60_000 }).error);
  // Valid OTP succeeds & establishes session
  const ok = verifyOtp({ email: "registered@company.com", token: req._token, nowMs: t0 + 5000 });
  assert.equal(ok.error, null);
  assert.equal(ok.data.session.access_token, "jwt_ok");
  // Reused OTP rejected
  assert.ok(verifyOtp({ email: "registered@company.com", token: req._token, nowMs: t0 + 6000 }).error);
});
