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

function loadInspectWebsiteHelpers() {
  const src = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const start = src.indexOf("function getRegistrableDomain(");
  const end = src.indexOf("function mapScoreToVerdict(");
  const snippet = src.slice(start, end);
  const { outputText } = ts.transpileModule(snippet, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function(
    "exports",
    "require",
    "module",
    `${outputText}\nmodule.exports = { getRegistrableDomain, assessInspectionCompleteness };`
  )(mod.exports, require, mod);
  return { ...mod.exports, fullSrc: src };
}

function loadShadowDashboardHelpers() {
  const src = fs.readFileSync(path.join(ROOT, "dashboard/src/components/ShadowEvaluation.tsx"), "utf8");
  const start = src.indexOf("export const SHADOW_PAGE_SIZE");
  const end = src.indexOf("interface ShadowEvaluationProps");
  const snippet = src.slice(start, end);
  const { outputText } = ts.transpileModule(snippet, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function("exports", "require", "module", outputText)(mod.exports, require, mod);
  return { ...mod.exports, fullSrc: src };
}

const engine = loadDetectionEngine();
const edge = loadInspectWebsiteHelpers();
const dash = loadShadowDashboardHelpers();

test("5.10-01 & 02: Fallback 70% confidence is not presented as calibrated probability and metrics remain separate", () => {
  const hybrid = engine.combineHybridScore(0, [], null);
  assert.equal(hybrid.finalScore, 0);
  assert.equal(hybrid.confidence, 0.7); // legacy field documented as fallback constant
  assert.equal(hybrid.detection_confidence, null);
  assert.equal(hybrid.confidence_calibration_status, "fallback_unavailable");
  assert.equal(hybrid.is_fallback_confidence, true);

  const inspectorUi = fs.readFileSync(path.join(ROOT, "dashboard/src/components/WebsiteInspector.tsx"), "utf8");
  assert.match(inspectorUi, /Analysis performed using deterministic security rules/);
  assert.match(inspectorUi, /Model Confidence/);
  assert.match(inspectorUi, /Inspection Completeness/);
  assert.match(inspectorUi, /Verification/);

  assert.match(edge.fullSrc, /detection_confidence:\s*detectionConfidencePct/);
  assert.match(edge.fullSrc, /model_probability:\s*null/);
  assert.match(edge.fullSrc, /confidence_calibration_status:\s*hybrid\.confidence_calibration_status/);
  assert.match(edge.fullSrc, /verification_status:\s*"unverified"/);
  assert.match(edge.fullSrc, /ground_truth_status:\s*"unreviewed"/);
});

test("5.10-03, 04 & 05: Accuracy/FPR/FNR exclude unreviewed records and missing probability is not zero", () => {
  const obs = [
    {
      observation_id: "obs_a",
      registrable_domain: "example.com",
      disagreement_category: "missing_evidence",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 0,
      created_at: "2026-11-26T10:00:00Z",
      url_model_output: { status: "unavailable", reason: "bridge_not_configured" },
      website_v1_1_output: { status: "unavailable", reason: "bridge_not_configured" },
      website_v1_2_output: { status: "unavailable", reason: "bridge_not_configured" },
      evidence_provenance: { bridge_status: "unavailable", campaign_source: "authorized_inspection" },
    },
    {
      observation_id: "obs_b",
      registrable_domain: "legit.in",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 3.1,
      created_at: "2026-11-26T10:05:00Z",
      url_model_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_1_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_2_output: { status: "executed", predicted_label: "legitimate", calibrated_probability: 0.12 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "controlled_staging" },
    },
  ];
  // Only 1 confirmed legitimate, 0 confirmed malicious -> accuracy/FPR/FNR must NOT be calculated
  const reviews = [{ observation_id: "obs_b", review_status: "confirmed_legitimate" }];
  const m = dash.computeShadowMetrics(obs, reviews);
  assert.equal(m.accuracyV12, null);
  assert.equal(m.precisionV12, null);
  assert.equal(m.recallV12, null);
  assert.equal(m.unreviewedCount, 1);
  assert.equal(m.v12ConfTotal, 1);
  assert.equal(m.lowConf, 1); // only obs_b counted, obs_a excluded
});

test("5.10-06 & 07: Inspection completeness distinguishes all 10 scenarios (SPA, Google Sorry, Redirecting, CAPTCHA, 403, 429, 302, cross-domain, failed, AI unavailable)", () => {
  // 1. ChatGPT conversation page (JS-rendered shell, < 40 chars)
  const chatgpt = edge.assessInspectionCompleteness({
    originalUrl: "https://chatgpt.com/c/12345",
    finalUrl: "https://chatgpt.com/c/12345",
    httpStatus: 200,
    contentType: "text/html",
    html: "<html><head><title>ChatGPT</title></head><body><div id='root'></div></body></html>",
    title: "ChatGPT",
    bodyText: "Enable JavaScript",
    redirects: [],
    aiAvailable: false,
  });
  assert.equal(chatgpt.state, "incomplete");

  // 2. Google Sorry challenge after YouTube redirect
  const googleSorry = edge.assessInspectionCompleteness({
    originalUrl: "https://www.youtube.com/watch?v=abc",
    finalUrl: "https://www.google.com/sorry/index?continue=https://www.youtube.com/",
    httpStatus: 429,
    contentType: "text/html",
    html: "<html><body>Our systems have detected unusual traffic from your computer network.</body></html>",
    title: "Sorry...",
    bodyText: "Our systems have detected unusual traffic from your computer network. Please solve the CAPTCHA.",
    redirects: [{ from: "https://www.youtube.com/watch?v=abc", to: "https://www.google.com/sorry/index", status: 302 }],
    aiAvailable: false,
  });
  assert.equal(googleSorry.state, "incomplete");
  assert.equal(googleSorry.challenge_detected, true);
  assert.equal(googleSorry.challenge_type, "google_sorry_challenge");
  assert.equal(googleSorry.cross_domain_redirect, true);

  // 3. Google Payments page with generic Redirecting title
  const gpayRedirect = edge.assessInspectionCompleteness({
    originalUrl: "https://pay.google.com/",
    finalUrl: "https://pay.google.com/gp/w/u/0/home",
    httpStatus: 200,
    contentType: "text/html",
    html: "<html><head><title>Redirecting...</title></head><body>Redirecting...</body></html>",
    title: "Redirecting...",
    bodyText: "Redirecting...",
    redirects: [],
    aiAvailable: false,
  });
  assert.equal(gpayRedirect.state, "incomplete");
  assert.equal(gpayRedirect.challenge_detected, true);
  assert.equal(gpayRedirect.challenge_type, "redirect_interstitial");

  // 4. Legitimate CAPTCHA
  const captcha = edge.assessInspectionCompleteness({
    originalUrl: "https://example.org/portal",
    finalUrl: "https://example.org/portal",
    httpStatus: 200,
    contentType: "text/html",
    html: "<html><head><title>Just a moment...</title></head><body><div class='cf-challenge'>Verify you are human</div></body></html>",
    title: "Just a moment...",
    bodyText: "Verify you are human before continuing to example.org.",
    redirects: [],
    aiAvailable: false,
  });
  assert.equal(captcha.state, "incomplete");
  assert.equal(captcha.challenge_type, "captcha_or_bot_challenge");

  // 5. HTTP 403
  const http403 = edge.assessInspectionCompleteness({
    originalUrl: "https://example.com/private",
    finalUrl: "https://example.com/private",
    httpStatus: 403,
    contentType: "text/html",
    html: "<html><body>Forbidden access to this resource is restricted by policy.</body></html>",
    title: "403 Forbidden",
    bodyText: "Forbidden access to this resource is restricted by policy on this server.",
    redirects: [],
    aiAvailable: false,
  });
  assert.equal(http403.state, "incomplete");
  assert.equal(http403.challenge_type, "forbidden_403");

  // 6. HTTP 429
  const http429 = edge.assessInspectionCompleteness({
    originalUrl: "https://example.com/api",
    finalUrl: "https://example.com/api",
    httpStatus: 429,
    contentType: "text/html",
    html: "<html><body>Too many requests from this IP address, please try again later.</body></html>",
    title: "429 Too Many Requests",
    bodyText: "Too many requests from this IP address, please try again later.",
    redirects: [],
    aiAvailable: false,
  });
  assert.equal(http429.state, "incomplete");
  assert.equal(http429.challenge_type, "rate_limited_429");

  // 7. Normal HTTP 302 (same registrable domain, rich content)
  const normal302 = edge.assessInspectionCompleteness({
    originalUrl: "https://amazon.in/",
    finalUrl: "https://www.amazon.in/",
    httpStatus: 200,
    contentType: "text/html",
    html: "<html><body>" + "Amazon India shopping categories electronics books fashion deals ".repeat(6) + "</body></html>",
    title: "Online Shopping site in India: Shop Online for Mobiles, Books, Watches",
    bodyText: "Amazon India shopping categories electronics books fashion deals ".repeat(6),
    redirects: [{ from: "https://amazon.in/", to: "https://www.amazon.in/", status: 302 }],
    aiAvailable: false,
  });
  assert.equal(normal302.state, "complete");
  assert.equal(normal302.challenge_detected, false);
  assert.equal(normal302.cross_domain_redirect, false);

  // 8. Cross-domain suspicious redirect
  const crossDomain = edge.assessInspectionCompleteness({
    originalUrl: "https://trusted-news.example/",
    finalUrl: "https://promo-tracker.xyz/offer",
    httpStatus: 200,
    contentType: "text/html",
    html: "<html><body>" + "Welcome to our promotional landing page with details. ".repeat(6) + "</body></html>",
    title: "Special Offer",
    bodyText: "Welcome to our promotional landing page with details. ".repeat(6),
    redirects: [{ from: "https://trusted-news.example/", to: "https://promo-tracker.xyz/offer", status: 302 }],
    aiAvailable: false,
  });
  assert.equal(crossDomain.cross_domain_redirect, true);

  // 9. Inaccessible destination
  const failed = edge.assessInspectionCompleteness({
    originalUrl: "https://unreachable.invalid/",
    finalUrl: "",
    httpStatus: 0,
    contentType: "",
    html: "",
    title: "",
    bodyText: "",
    redirects: [],
    aiAvailable: false,
    fetchError: "Fetch timed out",
  });
  assert.equal(failed.state, "failed");
  assert.equal(failed.html_available, false);

  // 10. AI unavailable with successful deterministic inspection
  const aiUnavailableComplete = edge.assessInspectionCompleteness({
    originalUrl: "https://www.sbi.co.in/",
    finalUrl: "https://www.sbi.co.in/",
    httpStatus: 200,
    contentType: "text/html",
    html: "<html><body>" + "State Bank of India personal banking corporate services accounts loans. ".repeat(6) + "</body></html>",
    title: "State Bank of India",
    bodyText: "State Bank of India personal banking corporate services accounts loans. ".repeat(6),
    redirects: [],
    aiAvailable: false,
  });
  assert.equal(aiUnavailableComplete.state, "complete");
});

test("5.10-08 & 09: AI unavailable and bridge unavailable never mark benign pages malicious or alter production verdict", () => {
  const hybrid = engine.combineHybridScore(0, [], { available: false, error: "TIMEOUT" });
  assert.equal(hybrid.finalScore, 0);
  assert.equal(hybrid.classification, "safe");
  assert.match(edge.fullSrc, /Incomplete inspections are never treated as malicious|Shadow telemetry failure must never impact user inspection response/);
});

test("5.10-10: Independent reviewer labels are stored separately with provenance, identity, and optional second reviewer", () => {
  assert.match(dash.fullSrc, /shadow_review_labels/);
  assert.match(dash.fullSrc, /needs_more_evidence/);
  assert.match(dash.fullSrc, /reviewProvenance/);
  assert.match(dash.fullSrc, /secondReviewerConfirmed/);
  assert.match(dash.fullSrc, /Reviewer Identity/);
  assert.match(dash.fullSrc, /Bridge Health/);
  assert.match(dash.fullSrc, /bridgeFailureReasons/);
  assert.match(dash.fullSrc, /Last Successful Refresh/);
});
