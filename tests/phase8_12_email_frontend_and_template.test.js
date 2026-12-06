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

test("Phase 8.12 (Part 2): OTP HTML email template includes Copy Code, selectable OTP, warning, and no raw OTP in subject or URL", () => {
  const EmailTemplates = loadEmailTemplates();
  const { subject, html } = EmailTemplates.verificationCode("482913", "recipient_verification", 5);

  assert.equal(subject, "Verify your email address — ScamShield");
  assert.equal(subject.includes("482913"), false);
  assert.ok(html.includes("Verify Your Email Address"));
  assert.ok(html.includes("482913"));
  assert.ok(html.includes("Copy Code"));
  assert.ok(html.includes("user-select: all"));
  assert.ok(html.includes("Expires in 5 minutes"));
  assert.ok(html.includes("Never share this verification code with anyone"));
  assert.equal(/<script/i.test(html), false);
  assert.equal(/href="http[^"]*482913/.test(html), false);
});

test("Phase 8.12 (Part 1, 3, 4): Standardized error codes, masked email UI, Change/Remove, and EmailProtection search/pagination", () => {
  const emailSender = readRepoFile("supabase/functions/_shared/emailSender.ts");
  const reqVer = readRepoFile("supabase/functions/request-email-verification/index.ts");
  const emailConn = readRepoFile("dashboard/src/components/EmailConnections.tsx");
  const emailProt = readRepoFile("dashboard/src/components/EmailProtection.tsx");

  for (const code of [
    "MAIL_CONFIGURATION_MISSING",
    "MAIL_AUTHENTICATION_FAILED",
    "MAIL_SENDER_NOT_VERIFIED",
    "MAIL_PROVIDER_REJECTED",
    "MAIL_PROVIDER_UNAVAILABLE",
    "MAIL_PROVIDER_TIMEOUT",
    "MAIL_RATE_LIMITED",
  ]) {
    assert.ok(emailSender.includes(code), `emailSender missing ${code}`);
    assert.ok(reqVer.includes(code), `request-email-verification missing ${code}`);
  }
  assert.ok(reqVer.includes("OTP_DATABASE_ERROR"));
  assert.ok(reqVer.includes("AUTHENTICATION_REQUIRED"));

  assert.equal(emailConn.includes("Manual Email Alert Verification"), false);
  assert.equal(emailConn.includes("OAuth Provider Setup Guide"), false);

  assert.ok(emailProt.includes("scanSearch"));
  assert.ok(emailProt.includes("pagedScans"));
  assert.ok(emailProt.includes("metricFilter"));
});
