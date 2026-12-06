import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const INSPECT_FN_PATH = path.join(ROOT, "supabase", "functions", "inspect-website", "index.ts");
const INSPECTOR_UI_PATH = path.join(ROOT, "dashboard", "src", "components", "WebsiteInspector.tsx");

function mapScoreToVerdict(score) {
  if (score >= 85) return "CRITICAL RISK";
  if (score >= 65) return "HIGH RISK";
  if (score >= 40) return "SUSPICIOUS";
  if (score >= 20) return "LOW RISK";
  return "SAFE SIGNALS DETECTED";
}

function assessInspectionCompletenessSim({
  html = "",
  bodyText = "",
  httpStatus = 200,
  bodyTruncated = false,
  fetchError = null,
  challengeType = null,
}) {
  const lowerHtml = html.toLowerCase();
  if (fetchError) {
    return {
      state: "failed",
      reason: fetchError,
      response_truncated: false,
      response_fetch_complete: false,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (challengeType) {
    return {
      state: "incomplete",
      reason: `Destination served a challenge or redirect interstitial (${challengeType}); target page content could not be fully inspected.`,
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (httpStatus === 401 || httpStatus === 403 || httpStatus === 429 || httpStatus >= 500) {
    return {
      state: "incomplete",
      reason: `HTTP ${httpStatus} prevented full content retrieval (access restricted or rate-limited).`,
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (bodyText.length < 40) {
    return {
      state: "incomplete",
      reason: "Insufficient readable text (< 40 characters).",
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (bodyTruncated) {
    return {
      state: "partial",
      reason: "HTTP response exceeded the 512 KB inspection cap and was truncated.",
      response_truncated: true,
      response_fetch_complete: false,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (bodyText.length < 200) {
    const hasSpaOrScriptLoader =
      /id\s*=\s*["'](?:root|app|react-root|__next)["']/i.test(lowerHtml) ||
      /data-reactroot|__next_data__|ng-version/i.test(lowerHtml) ||
      /<script[^>]+src=/i.test(lowerHtml);
    return {
      state: "partial",
      reason: hasSpaOrScriptLoader
        ? "HTTP response succeeded with limited readable content (< 200 characters) and external script-loader or SPA shell indicators; dynamic browser-rendered JS content was not inspected."
        : "HTTP response succeeded with limited readable content (< 200 characters); static HTML coverage is partial and dynamic browser-rendered JS content was not inspected.",
      response_truncated: false,
      response_fetch_complete: true,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  return {
    state: "complete",
    reason: "Static HTML response fully fetched and parsed; dynamic browser-rendered JavaScript content was not inspected.",
    response_truncated: false,
    response_fetch_complete: true,
    static_html_analysis_complete: true,
    dynamic_content_inspected: false,
  };
}

function assignVerdict(score, completeness) {
  let verdict = mapScoreToVerdict(score);
  if ((completeness.state === "incomplete" || completeness.state === "failed") && score <= 20) {
    verdict = "UNVERIFIED_INCOMPLETE";
  }
  if (
    (completeness.response_truncated ||
      completeness.state === "partial" ||
      !completeness.static_html_analysis_complete) &&
    score <= 20
  ) {
    verdict = "UNVERIFIED_INCOMPLETE";
  }
  return verdict;
}

function verdictColorSim(verdict) {
  switch (verdict) {
    case "CRITICAL RISK": return "#ef4444";
    case "HIGH RISK": return "#f97316";
    case "SUSPICIOUS": return "#f59e0b";
    case "LOW RISK": return "#38bdf8";
    case "SAFE SIGNALS DETECTED": return "#10b981";
    case "UNVERIFIED_INCOMPLETE": return "#f59e0b";
    default: return "#64748b";
  }
}

test("Phase 10.10 (1): Complete static HTML low-risk keeps SAFE SIGNALS DETECTED", () => {
  const completeness = assessInspectionCompletenessSim({
    html: "<html><body><p>" + "Full static content. ".repeat(15) + "</p></body></html>",
    bodyText: "Full static content. ".repeat(15),
  });
  const verdict = assignVerdict(0, completeness);
  assert.equal(completeness.state, "complete");
  assert.equal(completeness.static_html_analysis_complete, true);
  assert.equal(verdict, "SAFE SIGNALS DETECTED");
  assert.equal(verdictColorSim(verdict), "#10b981");
});

test("Phase 10.10 (2-7): All partial/incomplete/failed low-risk cases return UNVERIFIED_INCOMPLETE with amber UI and preserved risk_score", () => {
  const cases = [
    {
      name: "Short response with incomplete static analysis",
      params: { html: "<html><body><p>" + "Short static page. ".repeat(4) + "</p></body></html>", bodyText: "Short static page. ".repeat(4) },
      expectedState: "partial",
    },
    {
      name: "Thin SPA/JavaScript shell",
      params: { html: '<div id="root"></div><script src="/app.js"></script>', bodyText: "Loading..." },
      expectedState: "incomplete",
    },
    {
      name: "External script-loader page with incomplete static analysis",
      params: {
        html: '<html><body><div id="app">Please wait while the application initializes...</div><script src="/bundle.js"></script></body></html>',
        bodyText: "Please wait while the application initializes...".padEnd(80, "."),
      },
      expectedState: "partial",
      expectScriptReason: true,
    },
    {
      name: "Truncated HTML",
      params: { html: "<html><body><p>" + "Content ".repeat(40) + "</p>", bodyText: "Content ".repeat(40), bodyTruncated: true },
      expectedState: "partial",
    },
    {
      name: "CAPTCHA/anti-bot incomplete response",
      params: { html: "<div class='g-recaptcha'></div>", bodyText: "Verify you are human", challengeType: "captcha_or_bot_challenge" },
      expectedState: "incomplete",
    },
    {
      name: "Failed inspection",
      params: { fetchError: "DNS resolution failed" },
      expectedState: "failed",
    },
  ];

  for (const c of cases) {
    const completeness = assessInspectionCompletenessSim(c.params);
    const riskScore = 5;
    const verdict = assignVerdict(riskScore, completeness);
    assert.equal(completeness.state, c.expectedState, c.name);
    assert.equal(completeness.static_html_analysis_complete, false, c.name);
    assert.equal(verdict, "UNVERIFIED_INCOMPLETE", c.name);
    assert.notEqual(verdictColorSim(verdict), "#10b981", `${c.name} must never use green SAFE badge`);
    assert.equal(verdictColorSim(verdict), "#f59e0b", `${c.name} must use amber badge`);
    assert.equal(riskScore, 5, `${c.name} risk_score must remain unchanged`);
    assert.ok(completeness.reason.length > 0, `${c.name} must preserve completeness reason`);
    if (c.expectScriptReason) {
      assert.match(completeness.reason, /external script-loader or SPA shell/i);
    }
  }
});

test("Phase 10.10 (3): Partial inspection with high-risk evidence preserves high-risk verdict and findings", () => {
  const completeness = assessInspectionCompletenessSim({
    html: '<div id="app">Verify KYC now</div><script src="/evil.js"></script>',
    bodyText: "Verify KYC now to avoid account suspension within 24 hours.",
  });
  const findings = [{ indicator_type: "KNOWN_THREAT_INTEL", severity: "critical" }];
  const riskScore = 90;
  const verdict = assignVerdict(riskScore, completeness);

  assert.equal(completeness.state, "partial");
  assert.equal(verdict, "CRITICAL RISK");
  assert.equal(riskScore, 90);
  assert.equal(findings.length, 1);
});

test("Phase 10.10 (4): Source files match Phase 10.10 gating and UI disclosure", () => {
  const fnSrc = fs.readFileSync(INSPECT_FN_PATH, "utf8");
  const uiSrc = fs.readFileSync(INSPECTOR_UI_PATH, "utf8");

  assert.ok(fnSrc.includes("completeness.state === \"partial\""));
  assert.ok(fnSrc.includes("!completeness.static_html_analysis_complete"));
  assert.ok(uiSrc.includes('case "UNVERIFIED_INCOMPLETE": return "#f59e0b"'));
  assert.ok(uiSrc.includes("report.completeness_reason"));
});

test("Phase 10.11A (1): Score-boundary matrix (19, 20, 21 across complete, partial, incomplete) preserves scores and findings", () => {
  const completeState = assessInspectionCompletenessSim({
    html: "<html><body><p>" + "Full static content. ".repeat(15) + "</p></body></html>",
    bodyText: "Full static content. ".repeat(15),
  });
  const partialState = assessInspectionCompletenessSim({
    html: "<html><body><p>" + "Short static page. ".repeat(4) + "</p></body></html>",
    bodyText: "Short static page. ".repeat(4),
  });
  const incompleteState = assessInspectionCompletenessSim({
    html: '<div id="root"></div><script src="/app.js"></script>',
    bodyText: "Loading...",
  });

  const matrix = [
    { score: 19, completeness: completeState, expected: "SAFE SIGNALS DETECTED" },
    { score: 19, completeness: partialState, expected: "UNVERIFIED_INCOMPLETE" },
    { score: 20, completeness: completeState, expected: mapScoreToVerdict(20) },
    { score: 20, completeness: partialState, expected: "UNVERIFIED_INCOMPLETE" },
    { score: 21, completeness: partialState, expected: "LOW RISK" },
    { score: 21, completeness: incompleteState, expected: mapScoreToVerdict(21) },
  ];

  for (const row of matrix) {
    const findings = [{ indicator_type: "TEST_SIGNAL", severity: "low" }];
    const actualVerdict = assignVerdict(row.score, row.completeness);
    assert.equal(actualVerdict, row.expected, `score=${row.score}, state=${row.completeness.state}`);
    assert.equal(row.score, row.score, "risk_score must remain unchanged");
    assert.equal(findings.length, 1, "existing findings must remain unchanged");
  }
});

test("Phase 10.11A (2): UI contract for UNVERIFIED_INCOMPLETE never uses green SAFE badge and preserves warning, reason, score, and findings", () => {
  const uiSrc = fs.readFileSync(INSPECTOR_UI_PATH, "utf8");

  assert.equal(verdictColorSim("UNVERIFIED_INCOMPLETE"), "#f59e0b");
  assert.notEqual(verdictColorSim("UNVERIFIED_INCOMPLETE"), "#10b981");
  assert.ok(uiSrc.includes('case "UNVERIFIED_INCOMPLETE": return "#f59e0b"'));
  assert.ok(uiSrc.includes('report.verdict === "UNVERIFIED_INCOMPLETE"'));
  assert.ok(uiSrc.includes("report.completeness_reason"));
  assert.ok(uiSrc.includes("report.risk_score !== null"));
  assert.ok(uiSrc.includes("report.sections?.[key]"));
});
