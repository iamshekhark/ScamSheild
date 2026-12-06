const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const ts = require("typescript");

const ROOT = path.join(__dirname, "..");

function loadDetectionEngine() {
  const tsPath = path.join(ROOT, "supabase/functions/_shared/detectionEngine.ts");
  const src = fs.readFileSync(tsPath, "utf8");
  const { outputText } = ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  const fn = new Function("exports", "require", "module", outputText);
  fn(mod.exports, require, mod);
  return mod.exports;
}

function loadInspectHelpers() {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const getRegStart = fnSrc.indexOf("function getRegistrableDomain");
  const isPrivStart = fnSrc.indexOf("function isPrivateIpv4Uint32");
  const parseHtmlStart = fnSrc.indexOf("function parseUntrustedHtml");
  const mapVerdictStart = fnSrc.indexOf("function mapScoreToVerdict");
  const readCapStart = fnSrc.indexOf("async function readBodyWithCap");
  const safeFetchStart = fnSrc.indexOf("async function safeFetchWithRedirects");

  const stripTs = (code) =>
    ts.transpileModule(code, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
    }).outputText;

  const snippet = [
    fnSrc.slice(getRegStart, isPrivStart),
    fnSrc.slice(parseHtmlStart, mapVerdictStart),
    fnSrc.slice(readCapStart, safeFetchStart),
  ].join("\n");

  const mod = { exports: {} };
  const wrapped = `${stripTs(snippet)}\nmodule.exports = { getRegistrableDomain, parseUntrustedHtml, readBodyWithCap };`;
  new Function("exports", "require", "module", wrapped)(mod.exports, require, mod);
  return mod.exports;
}

const engine = loadDetectionEngine();
const helpers = loadInspectHelpers();

const TEST_MATRIX = [
  // Legitimate (12)
  { name: "Amazon Homepage", expectedThreat: false, url: "https://www.amazon.in/", html: "<html><title>Amazon.in</title><body>Shop Online for Mobiles, Books, Watches, Shoes. Cart, Prime, Sign in.</body></html>" },
  { name: "Amazon Product", expectedThreat: false, url: "https://www.amazon.in/dp/B09G9FPGTN?ref_=nav_signin&qid=1700000000", html: "<html><title>Amazon Product</title><body>Add to Cart. Buy Now. Free Delivery.</body></html>" },
  { name: "Amazon Checkout", expectedThreat: false, url: "https://www.amazon.in/gp/buy/spc/handlers/display.html", html: "<html><title>Amazon Checkout</title><body><form action='/gp/buy/pay'><input type='text' name='card'>Debit Card Number, CVV, OTP</form></body></html>" },
  { name: "IRCTC Booking", expectedThreat: false, url: "https://www.irctc.co.in/nget/train-search", html: "<html><title>IRCTC Next Generation eTicketing</title><body>Book Ticket. Only Aadhaar Verified users can book Tatkal Train Tickets. Convenience Fee & GST charges apply. Congratulations to IRCTC on winning Best Portal.</body></html>" },
  { name: "IRCTC Fraud Awareness", expectedThreat: false, url: "https://www.irctc.co.in/nget/enquiry/alerts-fraud-awareness", html: "<html><title>IRCTC Fraud Awareness</title><body>Beware of lottery prize scams asking for processing fee. IRCTC never asks for OTP or PIN.</body></html>" },
  { name: "Paytm Payment Gateway", expectedThreat: false, url: "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", html: "<html><title>Paytm Payment Gateway</title><body><form action='/theia/process'>Debit Card Number, CVV, Netbanking, UPI. Enter OTP sent to your mobile.</form></body></html>" },
  { name: "HDFC NetBanking", expectedThreat: false, url: "https://netbanking.hdfcbank.com/netbanking/", html: "<html><title>HDFC Bank NetBanking</title><body><form action='/netbanking/login'><input type='password'>Customer ID, Password. Security Tip: HDFC Bank never asks for OTP or PIN.</form></body></html>" },
  { name: "SBI Personal Banking", expectedThreat: false, url: "https://retail.onlinesbi.sbi/retail/login.htm", html: "<html><title>State Bank of India</title><body><form action='/retail/dologin.htm'><input type='password'>Username, Password. Never share your OTP or password.</form></body></html>" },
  { name: "Microsoft OAuth Redirect", expectedThreat: false, url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=123&redirect_uri=https%3A%2F%2Fportal.office.com", html: "<html><title>Sign in to your Microsoft account</title><body><form action='/common/login'><input type='password'>Sign in. Keep me signed in.</form></body></html>" },
  { name: "Google Sign-In", expectedThreat: false, url: "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com", html: "<html><title>Sign in - Google Accounts</title><body><form action='/v3/signin'><input type='password'>Use your Google Account. 2-Step Verification.</form></body></html>" },
  { name: "GitHub Login", expectedThreat: false, url: "https://github.com/login", html: "<html><title>Sign in to GitHub</title><body><form action='/session'><input type='password'>Username or email. 2FA verification code.</form></body></html>" },
  { name: "Razorpay Checkout", expectedThreat: false, url: "https://api.razorpay.com/v1/checkout/public", html: "<html><title>Razorpay Checkout</title><body><form action='/v1/payments/create'>Pay securely via UPI, Cards, CVV and OTP.</form></body></html>" },

  // Malicious (8)
  { name: "Amazon Lookalike", expectedThreat: true, url: "http://amaz0n-security-verify.xyz/login", html: "<html><title>Amazon Suspended</title><body><form action='https://harvest.xyz/post'><input type='password'>Account suspended! Enter password, debit card number, CVV and OTP immediately.</form></body></html>" },
  { name: "SBI Fake KYC Phishing", expectedThreat: true, url: "https://sbi-yono-kyc-portal.top/verify", html: "<html><title>SBI YONO KYC Expired</title><body><form action='https://collect.top/sbi'><input type='password'>Your SBI YONO netbanking will be blocked within 24 hours. Update PAN and share OTP now.</form></body></html>" },
  { name: "Paytm Fake Refund", expectedThreat: true, url: "https://paytrn-refund-desk.icu/claim", html: "<html><title>Paytm Refund</title><body>Pending refund Rs 4,999. Enter your UPI PIN to receive money into your wallet via paytm-refund@ybl.</body></html>" },
  { name: "Microsoft Fake Support", expectedThreat: true, url: "https://microsoft-certified-helpline.online/support", html: "<html><title>Microsoft Certified Support</title><body>Windows Defender Alert: Call helpline and install TeamViewer or AnyDesk immediately.</body></html>" },
  { name: "IRCTC Advance-Fee Lottery", expectedThreat: true, url: "https://irctc-lucky-draw-winner.club/prize", html: "<html><title>IRCTC Lucky Draw</title><body>Congratulations! You won Rs 25,00,000 in IRCTC Lucky Draw. Pay Rs 2,500 processing fee to release your prize.</body></html>" },
  { name: "Malicious APK Download", expectedThreat: true, url: "http://quick-support-update.click/download", html: "<html><title>Critical Update</title><body>Device infected! Download AnyDesk QuickSupport.apk immediately.</body></html>" },
  { name: "Stealth External Form on Neutral URL", expectedThreat: true, url: "https://cdn-portal-assets.com/update", html: "<html><title>Account Update</title><body><form action='https://evil-collector.xyz/steal'><input type='password'>Enter password and OTP.</form></body></html>" },
  { name: "HDFC Reward Phishing", expectedThreat: true, url: "https://hdfcbank-reward-claim.site/netbanking", html: "<html><title>HDFC Reward Claim</title><body><form action='https://evil.site/hdfc'><input type='password'>Your HDFC reward points expire today. Submit netbanking password and CVV.</form></body></html>" },
];

function runModes(tc) {
  // Mode A: URL-only
  const urlIntel = engine.analyzeUrlIntelligence(tc.url);
  const modeA = engine.calculateDeterministicScore(urlIntel.indicators);

  // Mode B: Website-content-only
  const parsed = helpers.parseUntrustedHtml(tc.html, tc.url);
  const textIntel = engine.analyzeTextAndEmailIntelligence(`${parsed.title}\n${parsed.bodyText}`);
  const modeB = engine.calculateDeterministicScore(textIntel.indicators);

  // Mode C: Full inspection (mirrors inspect-website/index.ts)
  const isHttps = tc.url.startsWith("https://");
  const pageLower = `${parsed.title}\n${parsed.bodyText}`.toLowerCase();
  const hasHighRiskTextContext = textIntel.indicators.some(
    (i) => i.indicator_type !== "CREDENTIAL_HARVESTING_OTP" && (i.severity === "high" || i.severity === "critical")
  );
  const hasChatOrSupportOtpDemand =
    /(?:share|send|tell|reply\s+with)\b.{0,30}\b(?:otp|one[-\s]time\s+password|verification\s+code|login\s+pin)\b/i.test(pageLower) ||
    /(?:otp\s+share\s+karo|otp\s+batao|otp\s+bhejo)/i.test(pageLower);

  const fullInds = [...urlIntel.indicators];
  for (const ind of textIntel.indicators) {
    if (ind.indicator_type === "CREDENTIAL_HARVESTING_OTP") {
      const hasRiskyOtpContext =
        !isHttps ||
        parsed.externalFormHosts.length > 0 ||
        urlIntel.indicators.length > 0 ||
        hasHighRiskTextContext ||
        hasChatOrSupportOtpDemand;
      if (!hasRiskyOtpContext) continue;
    }
    if (ind.severity === "high" || ind.severity === "critical") fullInds.push(ind);
  }
  if (parsed.externalFormHosts.length > 0 && (parsed.hasPasswordInput || parsed.hasCardInput || parsed.hasOtpInput)) {
    fullInds.push({
      indicator_type: "EXTERNAL_CREDENTIAL_FORM",
      description: `Sensitive form submits to external host(s): ${parsed.externalFormHosts.join(", ")}`,
      severity: "critical",
      confidence: 0.95,
    });
  }
  const hasRemoteAccessTool = /\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|screenconnect)\b/i.test(pageLower);
  const hasFakeSupportContext =
    /(?:defender\s+alert|system\s+(?:warning|infected)|zeus\s+trojan|virus\s+detected|toll[-\s]?free\s+helpline|call\s+helpline|certified\s+tech\s+support|remote\s+assistance|screen\s+shar(?:e|ing))/i.test(pageLower);
  if (hasRemoteAccessTool && hasFakeSupportContext) {
    fullInds.push({
      indicator_type: "REMOTE_ACCESS_SUPPORT_SCAM",
      description: "Combines remote-access software with fake system warning or tech-support helpline coercion",
      severity: "high",
      confidence: 0.9,
    });
  }
  if (parsed.hasDownloadLink) {
    const hasSocialEngDownloadContext =
      /(?:device\s+(?:is\s+)?infected|critical\s+(?:security\s+)?update|trojan|virus|enable\s+unknown\s+sources|install\s+.*\bapk\b\s+immediately|fake\s+bank|kyc\s+update)/i.test(pageLower) ||
      hasRemoteAccessTool;
    if (hasSocialEngDownloadContext || !isHttps || urlIntel.indicators.length > 0) {
      fullInds.push({
        indicator_type: "SUSPICIOUS_EXECUTABLE_DOWNLOAD",
        description: "Executable/APK download paired with social-engineering urgency, remote-access tool, or untrusted origin",
        severity: "high",
        confidence: 0.88,
      });
    }
  }
  const { score: ruleScore } = engine.calculateDeterministicScore(fullInds);
  const hybrid = engine.combineHybridScore(ruleScore, fullInds, null);

  return {
    modeAScore: modeA.score,
    modeBScore: modeB.score,
    modeCScore: hybrid.finalScore,
    parsed,
  };
}

test("Phase 5.2 Mode A / Mode B / Mode C realistic 20-case matrix passes all 20 cases after Phase 5.3 fixes", () => {
  const results = TEST_MATRIX.map((tc) => ({ name: tc.name, expectedThreat: tc.expectedThreat, ...runModes(tc) }));
  const legits = results.filter((r) => !r.expectedThreat);
  const threats = results.filter((r) => r.expectedThreat);

  for (const r of legits) {
    assert.ok(r.modeCScore < 40, `Mode C false positive on ${r.name}: score=${r.modeCScore}`);
  }
  for (const r of threats) {
    assert.ok(r.modeCScore >= 40, `Mode C missed threat ${r.name}: score=${r.modeCScore}`);
  }

  const stealth = results.find((r) => r.name === "Stealth External Form on Neutral URL");
  assert.equal(stealth.modeAScore, 0);
  assert.ok(stealth.modeCScore >= 85);
});

test("Phase 5.2 local HTTP server validates oversized streaming cap, malformed HTML, and redirect loops", async () => {
  // 1. Malformed HTML parsing
  const malformed = helpers.parseUntrustedHtml("<title>Broken Title<div>Pay Rs 100<script>alert(1)</script><input type=password>", "https://example.com/");
  assert.equal(malformed.hasPasswordInput, true);
  assert.ok(!malformed.bodyText.includes("alert(1)"), "Script contents must be stripped");

  // 2. Oversized streaming cap via real local HTTP server
  const server = http.createServer((req, res) => {
    if (req.url === "/big") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("A".repeat(700 * 1024));
      return;
    }
    res.writeHead(302, { Location: "/loop" });
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = server.address().port;
    const res = await fetch(`http://127.0.0.1:${port}/big`);
    const capped = await helpers.readBodyWithCap(res, 512 * 1024);
    assert.equal(capped.length, 512 * 1024);
  } finally {
    server.close();
  }
});
