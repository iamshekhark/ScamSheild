const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

const ROOT = path.join(__dirname, "..");

function loadEngine() {
  const src = fs.readFileSync(path.join(ROOT, "supabase/functions/_shared/detectionEngine.ts"), "utf8");
  const { outputText } = ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function("exports", "require", "module", outputText)(mod.exports, require, mod);
  return mod.exports;
}

const engine = loadEngine();

function evalDeterministicSite(url, title, bodyText, externalFormHosts, hasSensitive, hasDownloadLink) {
  const urlIntel = engine.analyzeUrlIntelligence(url);
  const textIntel = engine.analyzeTextAndEmailIntelligence(`${title}\n${bodyText}`);
  const isHttps = url.startsWith("https://");
  const pageLower = `${title}\n${bodyText}`.toLowerCase();
  const hasHighRiskTextContext = textIntel.indicators.some(
    (i) => i.indicator_type !== "CREDENTIAL_HARVESTING_OTP" && (i.severity === "high" || i.severity === "critical")
  );
  const hasChatOrSupportOtpDemand =
    /(?:share|send|tell|reply\s+with)\b.{0,30}\b(?:otp|one[-\s]time\s+password|verification\s+code|login\s+pin)\b/i.test(pageLower);

  const inds = [...urlIntel.indicators];
  for (const ind of textIntel.indicators) {
    if (ind.indicator_type === "CREDENTIAL_HARVESTING_OTP") {
      if (!(!isHttps || externalFormHosts.length > 0 || urlIntel.indicators.length > 0 || hasHighRiskTextContext || hasChatOrSupportOtpDemand)) {
        continue;
      }
    }
    if (ind.severity === "high" || ind.severity === "critical") inds.push(ind);
  }
  if (externalFormHosts.length > 0 && hasSensitive) {
    inds.push({ indicator_type: "EXTERNAL_CREDENTIAL_FORM", description: "ext", severity: "critical", confidence: 0.95 });
  }
  const hasRemoteTool = /\b(?:anydesk|teamviewer|quicksupport)\b/i.test(pageLower);
  const hasFakeSupport = /(?:defender\s+alert|toll[-\s]?free\s+helpline|remote\s+assistance|screen\s+shar(?:e|ing))/i.test(pageLower);
  if (hasRemoteTool && hasFakeSupport) {
    inds.push({ indicator_type: "REMOTE_ACCESS_SUPPORT_SCAM", description: "support", severity: "high", confidence: 0.9 });
  }
  if (hasDownloadLink) {
    const hasSocialEng = /(?:device\s+(?:is\s+)?infected|critical\s+update|trojan|virus|install\s+.*\bapk\b\s+immediately)/i.test(pageLower) || hasRemoteTool;
    if (hasSocialEng || !isHttps || urlIntel.indicators.length > 0) {
      inds.push({ indicator_type: "SUSPICIOUS_EXECUTABLE_DOWNLOAD", description: "dl", severity: "high", confidence: 0.88 });
    }
  }
  const { score } = engine.calculateDeterministicScore(inds);
  return engine.combineHybridScore(score, inds, null).finalScore;
}

test("Phase 5.7 independent deterministic regression suite (13 required categories)", () => {
  const legit = [
    ["Amazon bestseller", "https://www.amazon.in/gp/bestsellers", "Amazon Bestsellers", "Popular books and electronics", [], false, false],
    ["Spanish gov portal", "https://administracionelectronica.gob.es/", "Administracion Electronica", "Portal del Gobierno", [], false, false],
    ["Paytm same-origin OTP", "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", "Paytm Checkout", "Enter OTP sent to your mobile.", [], true, false],
    ["IRCTC booking", "https://www.irctc.co.in/nget/train-search", "IRCTC", "Book train ticket, convenience fee applies.", [], true, false],
    ["HDFC portal", "https://netbanking.hdfcbank.com/netbanking/", "HDFC NetBanking", "Customer ID, Password. Never share OTP.", [], true, false],
    ["Microsoft login", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", "Microsoft Sign In", "Sign in. Keep me signed in.", [], true, false],
    ["F-Droid downloads", "https://f-droid.org/en/packages/org.mozilla.fennec_fdroid/", "F-Droid", "Download APK", [], false, true],
    ["Legitimate support", "https://support.mozilla.org/en-US/kb/firefox-support", "Mozilla Support", "Official help articles", [], false, false],
    ["Legitimate checkout", "https://api.razorpay.com/v1/checkout/public", "Razorpay Checkout", "Pay securely via UPI, Cards, CVV.", [], true, false],
  ];
  for (const [name, u, t, b, ext, sens, dl] of legit) {
    const s = evalDeterministicSite(u, t, b, ext, sens, dl);
    assert.ok(s < 20, `Expected SAFE (<20) for ${name}, got ${s}`);
  }

  const mal = [
    ["Fake Microsoft support", "https://microsoft-certified-helpline.online/support", "Microsoft Certified Tech Support", "Windows Defender Alert: Call toll-free helpline and install TeamViewer.", [], false, true],
    ["Malicious APK download", "http://quick-support-update.click/download", "Critical Update", "Device infected with Zeus Trojan. Download QuickSupport.apk immediately.", [], false, true],
    ["External credential collection", "https://cdn-portal-assets.com/verify", "Verify", "Enter password and OTP.", ["harvest.xyz"], true, false],
    ["Remote-access support scam", "https://bank-kyc-helpdesk.site/assist", "KYC Help", "Screen sharing required: install AnyDesk and share OTP.", [], true, true],
  ];
  for (const [name, u, t, b, ext, sens, dl] of mal) {
    const s = evalDeterministicSite(u, t, b, ext, sens, dl);
    assert.ok(s >= 70, `Expected HIGH/CRITICAL (>=70) for ${name}, got ${s}`);
  }
});
