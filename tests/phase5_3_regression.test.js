const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

const ROOT = path.join(__dirname, "..");

function loadDetectionEngine() {
  const src = fs.readFileSync(path.join(ROOT, "supabase/functions/_shared/detectionEngine.ts"), "utf8");
  const { outputText } = ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function("exports", "require", "module", outputText)(mod.exports, require, mod);
  return mod.exports;
}

function loadParseHtml() {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const snip = [
    fnSrc.slice(fnSrc.indexOf("function getRegistrableDomain"), fnSrc.indexOf("function isPrivateIpv4Uint32")),
    fnSrc.slice(fnSrc.indexOf("function parseUntrustedHtml"), fnSrc.indexOf("function mapScoreToVerdict")),
  ].join("\n");
  const { outputText } = ts.transpileModule(snip, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function("exports", "require", "module", `${outputText}\nmodule.exports = { getRegistrableDomain, parseUntrustedHtml };`)(mod.exports, require, mod);
  return mod.exports.parseUntrustedHtml;
}

const engine = loadDetectionEngine();
const parseUntrustedHtml = loadParseHtml();

function inspectCase(url, html) {
  const urlIntel = engine.analyzeUrlIntelligence(url);
  const parsed = parseUntrustedHtml(html, url);
  const textIntel = engine.analyzeTextAndEmailIntelligence(`${parsed.title}\n${parsed.bodyText}`);
  const isHttps = url.startsWith("https://");
  const pageLower = `${parsed.title}\n${parsed.bodyText}`.toLowerCase();

  const hasHighRiskTextContext = textIntel.indicators.some(
    (i) => i.indicator_type !== "CREDENTIAL_HARVESTING_OTP" && (i.severity === "high" || i.severity === "critical")
  );
  const hasChatOrSupportOtpDemand =
    /(?:share|send|tell|reply\s+with)\b.{0,30}\b(?:otp|one[-\s]time\s+password|verification\s+code|login\s+pin)\b/i.test(pageLower) ||
    /(?:otp\s+share\s+karo|otp\s+batao|otp\s+bhejo)/i.test(pageLower);

  const indicators = [...urlIntel.indicators];
  for (const ind of textIntel.indicators) {
    if (ind.indicator_type === "CREDENTIAL_HARVESTING_OTP") {
      if (!(!isHttps || parsed.externalFormHosts.length > 0 || urlIntel.indicators.length > 0 || hasHighRiskTextContext || hasChatOrSupportOtpDemand)) {
        continue;
      }
    }
    if (ind.severity === "high" || ind.severity === "critical") indicators.push(ind);
  }
  if (parsed.externalFormHosts.length > 0 && (parsed.hasPasswordInput || parsed.hasCardInput || parsed.hasOtpInput)) {
    indicators.push({ indicator_type: "EXTERNAL_CREDENTIAL_FORM", description: "external form", severity: "critical", confidence: 0.95 });
  }
  const hasRemoteAccessTool = /\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|screenconnect)\b/i.test(pageLower);
  const hasFakeSupportContext =
    /(?:defender\s+alert|system\s+(?:warning|infected)|zeus\s+trojan|virus\s+detected|toll[-\s]?free\s+helpline|call\s+helpline|certified\s+tech\s+support|remote\s+assistance|screen\s+shar(?:e|ing))/i.test(pageLower);
  if (hasRemoteAccessTool && hasFakeSupportContext) {
    indicators.push({ indicator_type: "REMOTE_ACCESS_SUPPORT_SCAM", description: "remote support scam", severity: "high", confidence: 0.9 });
  }
  if (parsed.hasDownloadLink) {
    const hasSocialEngDownloadContext =
      /(?:device\s+(?:is\s+)?infected|critical\s+(?:security\s+)?update|trojan|virus|enable\s+unknown\s+sources|install\s+.*\bapk\b\s+immediately|fake\s+bank|kyc\s+update)/i.test(pageLower) ||
      hasRemoteAccessTool;
    if (hasSocialEngDownloadContext || !isHttps || urlIntel.indicators.length > 0) {
      indicators.push({ indicator_type: "SUSPICIOUS_EXECUTABLE_DOWNLOAD", description: "suspicious download", severity: "high", confidence: 0.88 });
    }
  }

  const { score } = engine.calculateDeterministicScore(indicators);
  const hybrid = engine.combineHybridScore(score, indicators, null);
  return { score: hybrid.finalScore, rules: indicators.map((i) => i.indicator_type) };
}

const REGRESSION_CASES = [
  // 8 Legitimate cases
  { name: "Paytm same-origin OTP checkout", expectedThreat: false, url: "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", html: "<title>Paytm</title><form action='/theia/pay'>Debit Card Number, CVV. Enter OTP sent to your mobile.</form>" },
  { name: "Legitimate bank OTP authentication", expectedThreat: false, url: "https://netbanking.hdfcbank.com/netbanking/auth", html: "<title>HDFC 3DS</title><form action='/netbanking/verify'><input type='password'>Enter OTP sent to your registered mobile.</form>" },
  { name: "Amazon homepage and product page", expectedThreat: false, url: "https://www.amazon.in/dp/B09G9FPGTN", html: "<title>Amazon.in</title><body>Add to cart. Buy now.</body>" },
  { name: "Amazon checkout", expectedThreat: false, url: "https://www.amazon.in/gp/buy/spc/handlers/display.html", html: "<title>Amazon Checkout</title><form action='/gp/buy/pay'>Card Number, CVV, OTP.</form>" },
  { name: "Spanish government portal", expectedThreat: false, url: "https://administracionelectronica.gob.es/", html: "<title>Portal de Administracion Electronica</title><body>Sede electronica del Gobierno de Espana.</body>" },
  { name: "Microsoft OAuth", expectedThreat: false, url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=https%3A%2F%2Fportal.office.com", html: "<title>Microsoft Sign In</title><form action='/common/login'><input type='password'>Sign in.</form>" },
  { name: "Legitimate remote-support software site", expectedThreat: false, url: "https://anydesk.com/en/downloads", html: "<title>AnyDesk Remote Desktop Software</title><body>Fast remote desktop software for IT teams and enterprise access.</body>" },
  { name: "Legitimate APK distribution site", expectedThreat: false, url: "https://f-droid.org/en/packages/org.mozilla.fennec_fdroid/", html: "<title>F-Droid - Free and Open Source Android App Repository</title><a href='/repo/fennec.apk'>Download APK</a></body>" },

  // 8 Malicious cases
  { name: "Fake Paytm OTP collection", expectedThreat: true, url: "https://paytrn-refund-desk.icu/claim", html: "<title>Paytm Refund</title><form action='https://evil.icu/steal'>Enter OTP and UPI PIN via paytm-refund@ybl.</form>" },
  { name: "External OTP harvesting", expectedThreat: true, url: "https://cdn-portal-assets.com/verify", html: "<title>Verify</title><form action='https://harvest.xyz/otp'><input type='password'>Enter OTP to verify.</form>" },
  { name: "Fake Amazon login page", expectedThreat: true, url: "https://amazon-account-suspended-check.xyz/login", html: "<title>Amazon Suspended</title><form action='https://steal.xyz/amz'><input type='password'>Account suspended. Enter password and OTP.</form>" },
  { name: "Amazon typosquatting", expectedThreat: true, url: "http://amaz0n-security-verify.xyz/login", html: "<title>Amazon</title><body>Sign in immediately.</body>" },
  { name: "Fake Microsoft support", expectedThreat: true, url: "https://microsoft-certified-helpline.online/support", html: "<title>Microsoft Certified Tech Support</title><body>Windows Defender Alert: Call toll-free helpline and install TeamViewer for remote assistance.</body>" },
  { name: "Remote-access scam instructions", expectedThreat: true, url: "https://bank-kyc-helpdesk.site/assist", html: "<title>KYC Help</title><body>Screen sharing required: install AnyDesk and share OTP with our executive.</body>" },
  { name: "Malicious APK download page", expectedThreat: true, url: "http://quick-support-update.click/download", html: "<title>Critical Security Update</title><body>Device is infected with Zeus Trojan. <a href='/QuickSupport.apk'>Download AnyDesk QuickSupport.apk immediately</a>.</body>" },
  { name: "Fake banking application installation", expectedThreat: true, url: "https://sbi-rewards-app-update.top/apk", html: "<title>SBI YONO Update</title><body>Your SBI KYC expires today. Install <a href='/sbi-kyc.apk'>sbi-kyc.apk</a> immediately to avoid block.</body>" },
];

test("Phase 5.3 16-case regression suite (8 legitimate, 8 malicious) & no double-counting", () => {
  for (const tc of REGRESSION_CASES) {
    const res = inspectCase(tc.url, tc.html);
    if (tc.expectedThreat) {
      assert.ok(res.score >= 70, `Expected HIGH/CRITICAL (>=70) for ${tc.name}, got ${res.score} (${res.rules.join(",")})`);
    } else {
      assert.ok(res.score < 20, `Expected SAFE (<20) for ${tc.name}, got ${res.score} (${res.rules.join(",")})`);
    }
  }

  // Verify calculateDeterministicScore does not double-count duplicate indicator_types
  const single = engine.calculateDeterministicScore([{ indicator_type: "RISKY_TLD", description: "a", severity: "medium", confidence: 0.7 }]);
  const dup = engine.calculateDeterministicScore([
    { indicator_type: "RISKY_TLD", description: "a", severity: "medium", confidence: 0.7 },
    { indicator_type: "RISKY_TLD", description: "b", severity: "medium", confidence: 0.8 },
  ]);
  assert.equal(dup.score, single.score);
  assert.equal(dup.confidence, 0.8);
});
