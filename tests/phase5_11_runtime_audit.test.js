const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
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

function loadEdgeInternals() {
  const src = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const start = src.indexOf("function getRegistrableDomain(");
  const end = src.indexOf("async function persistShadowObservationSafe(");
  const snippet = src.slice(start, end);
  const { outputText } = ts.transpileModule(snippet, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function(
    "exports",
    "require",
    "module",
    `${outputText}\nmodule.exports = { getRegistrableDomain, parseUntrustedHtml, assessInspectionCompleteness, mapScoreToVerdict };`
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
const edge = loadEdgeInternals();
const dash = loadShadowDashboardHelpers();

function buildEdgeResponsePayload(rawUrl, finalUrl, httpStatus, contentType, html, redirects, aiRes) {
  const parsed = edge.parseUntrustedHtml(html, finalUrl);
  const urlIntel = engine.analyzeUrlIntelligence(finalUrl);
  const textIntel = engine.analyzeTextAndEmailIntelligence(`${parsed.title}\n${parsed.bodyText}`);
  const indicators = [...urlIntel.indicators, ...textIntel.indicators];
  if (parsed.externalFormHosts.length > 0) {
    indicators.push({
      indicator_type: "EXTERNAL_CREDENTIAL_FORM",
      description: `Form posts to external host: ${parsed.externalFormHosts.join(", ")}`,
      severity: "critical",
      confidence: 0.95,
    });
  }
  const { score: ruleScore } = engine.calculateDeterministicScore(indicators);
  const hybrid = engine.combineHybridScore(ruleScore, indicators, aiRes);
  const verdict = edge.mapScoreToVerdict(hybrid.finalScore);
  const completeness = edge.assessInspectionCompleteness({
    originalUrl: rawUrl,
    finalUrl,
    httpStatus,
    contentType,
    html,
    title: parsed.title,
    bodyText: parsed.bodyText,
    redirects,
    aiAvailable: Boolean(aiRes?.available),
  });
  const detConf = hybrid.detection_confidence !== null ? Math.round(hybrid.detection_confidence * 100) : null;
  return {
    status: "completed",
    verdict,
    risk_score: hybrid.finalScore,
    detection_confidence: detConf,
    model_probability: null,
    confidence_calibration_status: hybrid.confidence_calibration_status,
    confidence_level: hybrid.detection_confidence === null ? "unavailable" : hybrid.detection_confidence >= 0.8 ? "high" : hybrid.detection_confidence >= 0.55 ? "medium" : "low",
    confidence_score: detConf,
    inspection_completeness: completeness.state,
    completeness_reason: completeness.reason,
    challenge_detected: completeness.challenge_detected,
    challenge_type: completeness.challenge_type,
    cross_domain_redirect: completeness.cross_domain_redirect,
    verification_status: "unverified",
    ground_truth_status: "unreviewed",
    redirects,
    parsed,
    completeness,
  };
}

test("5.11-1: Runtime Confidence Correction across Cases A-E", () => {
  const benignHtml = "<html><head><title>Example Portal</title></head><body>" + "Welcome to the official informational portal. ".repeat(8) + "</body></html>";
  const malHtml = "<html><head><title>Verify Account</title></head><body>URGENT: Your KYC expired! Enter your OTP immediately.<form action='https://evil-collect.xyz/steal'><input type='password'></form></body></html>";

  // Case A: Gemini unavailable + zero deterministic findings
  const caseA = buildEdgeResponsePayload("https://example.com/", "https://example.com/", 200, "text/html", benignHtml, [], null);
  assert.equal(caseA.risk_score, 0);
  assert.equal(caseA.detection_confidence, null);
  assert.equal(caseA.confidence_score, null);
  assert.equal(caseA.confidence_level, "unavailable");
  assert.equal(caseA.confidence_calibration_status, "fallback_unavailable");
  assert.equal(caseA.model_probability, null);

  // Case B: Gemini unavailable + deterministic findings
  const caseB = buildEdgeResponsePayload("http://paytrn-security.xyz/login", "http://paytrn-security.xyz/login", 200, "text/html", malHtml, [], { available: false, error: "TIMEOUT" });
  assert.ok(caseB.risk_score >= 90);
  assert.equal(caseB.detection_confidence, 85);
  assert.equal(caseB.confidence_calibration_status, "uncalibrated_heuristic");
  assert.equal(caseB.model_probability, null);

  // Case C: Gemini available + zero deterministic findings
  const caseC = buildEdgeResponsePayload("https://example.com/", "https://example.com/", 200, "text/html", benignHtml, [], { available: true, risk_score: 5, confidence: 0.9 });
  assert.equal(caseC.risk_score, 5);
  assert.equal(caseC.detection_confidence, 88);
  assert.equal(caseC.confidence_calibration_status, "uncalibrated_ai");
  assert.equal(caseC.model_probability, null);

  // Case D: Gemini available + malicious findings
  const caseD = buildEdgeResponsePayload("http://paytrn-security.xyz/login", "http://paytrn-security.xyz/login", 200, "text/html", malHtml, [], { available: true, risk_score: 96, confidence: 0.92 });
  assert.ok(caseD.risk_score >= 90);
  assert.equal(caseD.detection_confidence, 89);
  assert.equal(caseD.confidence_calibration_status, "uncalibrated_heuristic");
  assert.equal(caseD.model_probability, null);

  // Case E: Candidate bridge unavailable never changes production verdict or score
  assert.equal(caseB.verdict, "CRITICAL RISK");
  assert.equal(caseA.verdict, "SAFE SIGNALS DETECTED");
});

test("5.11-2: Real HTTP Server Runtime Completeness Verification (all 13 controlled fixtures)", async () => {
  const server = http.createServer((req, res) => {
    const u = req.url || "/";
    if (u === "/legit") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>Official Portal</title></head><body>" + "Trusted banking information and customer support details. ".repeat(8) + "</body></html>");
    } else if (u === "/chatgpt") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>ChatGPT</title></head><body><div id='root'></div><script>window.__NEXT_DATA__={}</script></body></html>");
    } else if (u === "/sorry-redirect") {
      res.writeHead(302, { Location: "/sorry/index?continue=https://youtube.com/" });
      res.end();
    } else if (u.startsWith("/sorry/index")) {
      res.writeHead(429, { "Content-Type": "text/html" });
      res.end("<html><head><title>Sorry...</title></head><body>Our systems have detected unusual traffic from your computer network.</body></html>");
    } else if (u === "/captcha") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>Just a moment...</title></head><body><div class='cf-challenge'>Verify you are human</div></body></html>");
    } else if (u === "/redirecting") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>Redirecting...</title></head><body>Redirecting...</body></html>");
    } else if (u === "/403") {
      res.writeHead(403, { "Content-Type": "text/html" });
      res.end("<html><head><title>403 Forbidden</title></head><body>Access denied to this resource by server policy.</body></html>");
    } else if (u === "/429") {
      res.writeHead(429, { "Content-Type": "text/html" });
      res.end("<html><head><title>429 Too Many Requests</title></head><body>Rate limit exceeded. Please retry after 60 seconds.</body></html>");
    } else if (u === "/500") {
      res.writeHead(500, { "Content-Type": "text/html" });
      res.end("<html><head><title>500 Internal Server Error</title></head><body>Temporary server error occurred while processing request.</body></html>");
    } else if (u === "/302-ok") {
      res.writeHead(302, { Location: "/legit" });
      res.end();
    } else if (u === "/empty") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("");
    } else if (u === "/js-shell") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>App</title></head><body><noscript>Enable JavaScript to run this app.</noscript><script>console.log('boot');</script></body></html>");
    } else if (u === "/timeout") {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200);
          res.end("late");
        }
      }, 1000);
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;

  async function runLocalHttpFetch(pathUrl, logicalUrl, timeoutMs = 300) {
    let cur = `${base}${pathUrl}`;
    const redirects = [];
    for (let i = 0; i < 4; i++) {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const resp = await fetch(cur, { redirect: "manual", signal: ctrl.signal });
        clearTimeout(t);
        if (resp.status >= 300 && resp.status < 400) {
          const loc = resp.headers.get("location");
          const next = new URL(loc, cur).toString();
          const nextLogical = loc.startsWith("/sorry") ? "https://www.google.com/sorry/index?continue=https://www.youtube.com/" : logicalUrl;
          redirects.push({ from: logicalUrl, to: nextLogical, status: resp.status });
          cur = next;
          logicalUrl = nextLogical;
          continue;
        }
        const html = await resp.text();
        return buildEdgeResponsePayload(logicalUrl, logicalUrl, resp.status, resp.headers.get("content-type") || "", html, redirects, null);
      } catch (err) {
        clearTimeout(t);
        const comp = edge.assessInspectionCompleteness({
          originalUrl: logicalUrl,
          finalUrl: "",
          httpStatus: 0,
          contentType: "",
          html: "",
          title: "",
          bodyText: "",
          redirects,
          aiAvailable: false,
          fetchError: err.name === "AbortError" ? "Fetch timed out" : err.message,
        });
        return { status: "unable_to_inspect", verdict: "UNABLE TO INSPECT", risk_score: null, inspection_completeness: comp.state, completeness: comp };
      }
    }
  }

  try {
    const rLegit = await runLocalHttpFetch("/legit", "https://official-portal.example/legit");
    const rChatgpt = await runLocalHttpFetch("/chatgpt", "https://chatgpt.com/c/12345");
    const rSorry = await runLocalHttpFetch("/sorry-redirect", "https://www.youtube.com/watch?v=abc");
    const rCaptcha = await runLocalHttpFetch("/captcha", "https://portal.example.org/login");
    const rRedir = await runLocalHttpFetch("/redirecting", "https://pay.google.com/");
    const r403 = await runLocalHttpFetch("/403", "https://example.com/private");
    const r429 = await runLocalHttpFetch("/429", "https://example.com/api");
    const r500 = await runLocalHttpFetch("/500", "https://example.com/error");
    const r302 = await runLocalHttpFetch("/302-ok", "https://official-portal.example/start");
    const rEmpty = await runLocalHttpFetch("/empty", "https://example.com/empty");
    const rJs = await runLocalHttpFetch("/js-shell", "https://app.example.com/");
    const rTimeout = await runLocalHttpFetch("/timeout", "https://slow.example.com/", 120);

    // Cross-domain redirect check using assessInspectionCompleteness directly with distinct domains
    const rCross = edge.assessInspectionCompleteness({
      originalUrl: "https://youtube.com/watch?v=1",
      finalUrl: "https://promo-redirect.xyz/landing",
      httpStatus: 200,
      contentType: "text/html",
      html: "<html><body>" + "Promotional content body text ".repeat(10) + "</body></html>",
      title: "Landing",
      bodyText: "Promotional content body text ".repeat(10),
      redirects: [{ from: "https://youtube.com/watch?v=1", to: "https://promo-redirect.xyz/landing", status: 302 }],
      aiAvailable: false,
    });

    assert.equal(rLegit.inspection_completeness, "complete");
    assert.equal(rLegit.risk_score, 0);

    assert.equal(rChatgpt.inspection_completeness, "incomplete");
    assert.equal(rChatgpt.risk_score, 0);

    assert.equal(rSorry.inspection_completeness, "incomplete");
    assert.equal(rSorry.challenge_detected, true);
    assert.equal(rSorry.challenge_type, "google_sorry_challenge");
    assert.equal(rSorry.risk_score, 0);

    assert.equal(rCaptcha.inspection_completeness, "incomplete");
    assert.equal(rCaptcha.challenge_type, "captcha_or_bot_challenge");
    assert.equal(rCaptcha.risk_score, 0);

    assert.equal(rRedir.inspection_completeness, "incomplete");
    assert.equal(rRedir.challenge_type, "redirect_interstitial");
    assert.equal(rRedir.risk_score, 0);

    assert.equal(r403.inspection_completeness, "incomplete");
    assert.equal(r403.risk_score, 0);

    assert.equal(r429.inspection_completeness, "incomplete");
    assert.equal(r429.risk_score, 0);

    assert.equal(r500.inspection_completeness, "incomplete");
    assert.equal(r500.risk_score, 0);

    assert.equal(r302.inspection_completeness, "complete");
    assert.equal(r302.redirects.length, 1);

    assert.equal(rCross.cross_domain_redirect, true);

    assert.equal(rEmpty.inspection_completeness, "incomplete");
    assert.equal(rEmpty.risk_score, 0);

    assert.equal(rJs.inspection_completeness, "incomplete");
    assert.equal(rJs.risk_score, 0);

    assert.equal(rTimeout.inspection_completeness, "failed");
    assert.equal(rTimeout.verdict, "UNABLE TO INSPECT");
    assert.equal(rTimeout.risk_score, null);
  } finally {
    server.close();
  }
});

test("5.11-3 & 4: Review security (self-confirmation blocked, auth session derived) and Dashboard-DB consistency", () => {
  const sql = fs.readFileSync(path.join(ROOT, "supabase/migrations/20261126000000_phase5_4_shadow_observation.sql"), "utf8");
  assert.match(sql, /WITH CHECK \(auth\.uid\(\) = reviewer_id AND length\(trim\(evidence_notes\)\) >= 10\)/);
  assert.match(dash.fullSrc, /Second-reviewer confirmation cannot be self-confirmed by the primary reviewer/);
  assert.match(dash.fullSrc, /authenticatedReviewerId = session\.user\.id/);
  assert.match(dash.fullSrc, /reviewer_id:\s*authenticatedReviewerId/);

  // 4 realistic observations (matching scenario: 4 persisted rows, bridge not configured for 2, executed for 2)
  const rows = [
    {
      observation_id: "obs_1",
      registrable_domain: "amazon.in",
      disagreement_category: "missing_evidence",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 0,
      created_at: "2026-11-26T18:10:00Z",
      url_model_output: { status: "unavailable", reason: "bridge_not_configured" },
      website_v1_1_output: { status: "unavailable", reason: "bridge_not_configured" },
      website_v1_2_output: { status: "unavailable", reason: "bridge_not_configured" },
      evidence_provenance: { bridge_status: "unavailable", campaign_source: "authorized_inspection" },
    },
    {
      observation_id: "obs_2",
      registrable_domain: "amazon.in",
      disagreement_category: "missing_evidence",
      inspection_completeness: "partial",
      html_dom_extraction_status: "url_only",
      model_latency_ms: 0,
      created_at: "2026-11-26T18:11:00Z",
      url_model_output: { status: "unavailable", reason: "bridge_not_configured" },
      website_v1_1_output: { status: "unavailable", reason: "bridge_not_configured" },
      website_v1_2_output: { status: "unavailable", reason: "bridge_not_configured" },
      evidence_provenance: { bridge_status: "unavailable", campaign_source: "authorized_inspection" },
    },
    {
      observation_id: "obs_3",
      registrable_domain: "sbi.co.in",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 4.5,
      created_at: "2026-11-26T18:12:00Z",
      url_model_output: { status: "executed", model_version: "url-model-v1.0.0", predicted_label: "legitimate" },
      website_v1_1_output: { status: "executed", model_version: "website-content-model-v1.1.0", predicted_label: "legitimate" },
      website_v1_2_output: { status: "executed", model_version: "website-content-model-v1.2.0", predicted_label: "legitimate", calibrated_probability: 0.08 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "controlled_staging" },
    },
    {
      observation_id: "obs_4",
      registrable_domain: "evil-kyc.xyz",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 5.5,
      created_at: "2026-11-26T18:13:00Z",
      url_model_output: { status: "executed", model_version: "url-model-v1.0.0", predicted_label: "malicious" },
      website_v1_1_output: { status: "executed", model_version: "website-content-model-v1.1.0", predicted_label: "phishing" },
      website_v1_2_output: { status: "executed", model_version: "website-content-model-v1.2.0", predicted_label: "phishing", calibrated_probability: 0.94 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "controlled_staging" },
    },
  ];
  const reviews = [
    { observation_id: "obs_3", review_status: "confirmed_legitimate" },
    { observation_id: "obs_4", review_status: "confirmed_malicious" },
    { observation_id: "obs_1", review_status: "inconclusive" },
  ];

  const m = dash.computeShadowMetrics(rows, reviews);
  assert.equal(m.total, 4);
  assert.equal(m.uniqueDomains, 3); // amazon.in, sbi.co.in, evil-kyc.xyz
  assert.equal(m.executedV12, 2);
  assert.equal(m.bridgeOk, 2);
  assert.equal(m.bridgeFailed, 2);
  assert.equal(m.reviewedCount, 3);
  assert.equal(m.unreviewedCount, 1);
  assert.equal(m.inconclusiveCount, 1);
  assert.equal(m.accuracyV12, "100.00"); // calculated ONLY from obs_3 and obs_4
  assert.equal(m.fpV12, 0);
  assert.equal(m.fnV12, 0);
  assert.equal(m.v12ConfTotal, 2);
  assert.deepEqual(m.executedModelVersions.sort(), [
    "url-model-v1.0.0",
    "website-content-model-v1.1.0",
    "website-content-model-v1.2.0",
  ]);
});
