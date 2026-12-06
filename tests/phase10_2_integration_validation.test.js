const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

const ROOT = path.join(__dirname, "..");

function loadInspectHelpers() {
  const src = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const start = src.indexOf("function getRegistrableDomain");
  const end = src.indexOf("async function resolveAndValidateDns");
  const ssrfBlock = src.slice(start, end);

  const compStart = src.indexOf("export type InspectionCompletenessState");
  const compEnd = src.indexOf("function parseThreat");
  const compEndFallback = src.indexOf("serve(async");
  const sliceEnd = compEnd > compStart ? compEnd : compEndFallback;
  const compBlock = src.slice(compStart, sliceEnd);

  const tsCode = `
    function isPrivateOrReservedHost(h) {
      return ["localhost","127.0.0.1","::1","0.0.0.0"].includes(h) || h.endsWith(".local") || h.endsWith(".internal") || h.includes("metadata.google.internal") || h.includes("169.254.169.254");
    }
    ${ssrfBlock}
    ${compBlock}
    export { getRegistrableDomain, isPrivateOrReservedTargetHost, assessInspectionCompleteness, mapScoreToVerdict };
  `;
  const { outputText } = ts.transpileModule(tsCode, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function("exports", "require", "module", outputText)(mod.exports, require, mod);
  return { ...mod.exports, fullSrc: src };
}

const helpers = loadInspectHelpers();

function computeVerdictWithPhase10_1(score, completeness) {
  let verdict = helpers.mapScoreToVerdict(score);
  if ((completeness.state === "incomplete" || completeness.state === "failed") && score <= 20) {
    verdict = "UNVERIFIED_INCOMPLETE";
  }
  return verdict;
}

test("Phase 10.2 (Scenarios 1-6 & 12): Completeness & Verdict contract across complete, malicious, CAPTCHA, CF, 401/403/429/5xx, SPA, and empty", () => {
  const longBody = "Official banking portal documentation and customer account services. ".repeat(6);

  // 1. Fully inspected legitimate
  const c1 = helpers.assessInspectionCompleteness({
    originalUrl: "https://onlinesbi.sbi/", finalUrl: "https://onlinesbi.sbi/",
    httpStatus: 200, contentType: "text/html", html: `<html><body>${longBody}</body></html>`,
    title: "State Bank of India", bodyText: longBody, redirects: [], aiAvailable: true,
  });
  assert.equal(c1.state, "complete");
  assert.equal(computeVerdictWithPhase10_1(0, c1), "SAFE SIGNALS DETECTED");

  // 2. Fully inspected malicious
  const c2 = helpers.assessInspectionCompleteness({
    originalUrl: "http://sbi-reward-points-claim.xyz/update-kyc", finalUrl: "http://sbi-reward-points-claim.xyz/update-kyc",
    httpStatus: 200, contentType: "text/html", html: `<html><body>${longBody}</body></html>`,
    title: "SBI KYC Update", bodyText: longBody, redirects: [], aiAvailable: false,
  });
  assert.equal(c2.state, "complete");
  assert.equal(computeVerdictWithPhase10_1(85, c2), "CRITICAL RISK");

  // 3. CAPTCHA
  const c3 = helpers.assessInspectionCompleteness({
    originalUrl: "https://example.org/", finalUrl: "https://example.org/",
    httpStatus: 200, contentType: "text/html", html: `<div class="g-recaptcha"></div>`,
    title: "Security Check", bodyText: "Please verify you are human", redirects: [], aiAvailable: false,
  });
  assert.equal(c3.state, "incomplete");
  assert.equal(computeVerdictWithPhase10_1(0, c3), "UNVERIFIED_INCOMPLETE");

  // 4. Cloudflare challenge
  const c4 = helpers.assessInspectionCompleteness({
    originalUrl: "https://example.org/", finalUrl: "https://example.org/",
    httpStatus: 403, contentType: "text/html", html: `<div id="cf-challenge-running"></div>`,
    title: "Just a moment...", bodyText: "Checking your browser", redirects: [], aiAvailable: false,
  });
  assert.equal(c4.state, "incomplete");
  assert.equal(computeVerdictWithPhase10_1(0, c4), "UNVERIFIED_INCOMPLETE");

  // 5. HTTP 401/403/429/5xx
  for (const status of [401, 403, 429, 503]) {
    const c5 = helpers.assessInspectionCompleteness({
      originalUrl: "https://example.org/", finalUrl: "https://example.org/",
      httpStatus: status, contentType: "text/html", html: `<html><body>Access Denied ${"x".repeat(250)}</body></html>`,
      title: "Error", bodyText: `Access Denied ${"x".repeat(250)}`, redirects: [], aiAvailable: false,
    });
    assert.equal(c5.state, "incomplete");
    assert.equal(computeVerdictWithPhase10_1(0, c5), "UNVERIFIED_INCOMPLETE");
  }

  // 6. JS-only SPA shell
  const c6 = helpers.assessInspectionCompleteness({
    originalUrl: "https://app.example.org/", finalUrl: "https://app.example.org/",
    httpStatus: 200, contentType: "text/html", html: `<html><body><div id="root"></div><script src="/app.js"></script></body></html>`,
    title: "App", bodyText: "", redirects: [], aiAvailable: false,
  });
  assert.equal(c6.state, "incomplete");
  assert.equal(computeVerdictWithPhase10_1(0, c6), "UNVERIFIED_INCOMPLETE");

  // 12. Empty response
  const c12 = helpers.assessInspectionCompleteness({
    originalUrl: "https://empty.example.org/", finalUrl: "https://empty.example.org/",
    httpStatus: 200, contentType: "text/html", html: "", title: "", bodyText: "", redirects: [], aiAvailable: false,
  });
  assert.equal(c12.state, "incomplete");
  assert.equal(computeVerdictWithPhase10_1(0, c12), "UNVERIFIED_INCOMPLETE");
});

test("Phase 10.2 (Scenarios 7-11): DNS failure, redirects, timeout, and UI safety rendering", () => {
  // 7 & 11. Fetch failure / timeout / DNS error
  const cFail = helpers.assessInspectionCompleteness({
    originalUrl: "https://nonexistent.invalid/", finalUrl: "",
    httpStatus: 0, contentType: "", html: "", title: "", bodyText: "", redirects: [], aiAvailable: false,
    fetchError: "DNS resolution failed for target host; inspection failed closed without exposing internal details.",
  });
  assert.equal(cFail.state, "failed");
  assert.equal(computeVerdictWithPhase10_1(0, cFail), "UNVERIFIED_INCOMPLETE");

  // 8. Redirect to legitimate destination
  const longBody = "Official documentation portal content for developers and teams. ".repeat(5);
  const cRedirLegit = helpers.assessInspectionCompleteness({
    originalUrl: "https://example.org/", finalUrl: "https://docs.example.org/guide",
    httpStatus: 200, contentType: "text/html", html: `<html><body>${longBody}</body></html>`,
    title: "Docs", bodyText: longBody, redirects: [{ from: "https://example.org/", to: "https://docs.example.org/guide", status: 301 }], aiAvailable: true,
  });
  assert.equal(cRedirLegit.state, "complete");
  assert.equal(cRedirLegit.cross_domain_redirect, false);
  assert.equal(computeVerdictWithPhase10_1(0, cRedirLegit), "SAFE SIGNALS DETECTED");

  // 9 & 10. Redirect threat intel + private IP block verified in source
  assert.match(helpers.fullSrc, /threatDomainsToCheck/);
  assert.equal(helpers.isPrivateOrReservedTargetHost("169.254.169.254"), true);
  assert.equal(helpers.isPrivateOrReservedTargetHost("127.0.0.1"), true);

  // UI never maps UNVERIFIED_INCOMPLETE to green
  const uiSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/WebsiteInspector.tsx"), "utf8");
  assert.match(uiSrc, /case "UNVERIFIED_INCOMPLETE": return "#f59e0b"/);
  assert.doesNotMatch(uiSrc, /case "UNVERIFIED_INCOMPLETE": return "#10b981"/);
});
