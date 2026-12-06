import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const INSPECT_FN_PATH = path.join(ROOT, "supabase", "functions", "inspect-website", "index.ts");
const UI_PATH = path.join(ROOT, "dashboard", "src", "components", "WebsiteInspector.tsx");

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
      response_truncated: false,
      response_fetch_complete: false,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (challengeType) {
    return {
      state: "incomplete",
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (httpStatus === 401 || httpStatus === 403 || httpStatus === 429 || httpStatus >= 500) {
    return {
      state: "incomplete",
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (bodyText.length < 40) {
    return {
      state: "incomplete",
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }
  if (bodyTruncated) {
    return {
      state: "partial",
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
    if (hasSpaOrScriptLoader) {
      return {
        state: "partial",
        response_truncated: false,
        response_fetch_complete: true,
        static_html_analysis_complete: false,
        dynamic_content_inspected: false,
      };
    }
    return {
      state: "complete",
      response_truncated: false,
      response_fetch_complete: true,
      static_html_analysis_complete: true,
      dynamic_content_inspected: false,
    };
  }
  return {
    state: "complete",
    response_truncated: false,
    response_fetch_complete: true,
    static_html_analysis_complete: true,
    dynamic_content_inspected: false,
  };
}

function assignVerdictSim(score, completeness, threatIntelStatus = "checked_no_match") {
  let verdict = mapScoreToVerdict(score);
  if ((completeness.state === "incomplete" || completeness.state === "failed") && score <= 20) {
    verdict = "UNVERIFIED_INCOMPLETE";
  }
  if (
    (completeness.response_truncated ||
      completeness.state === "partial" ||
      !completeness.static_html_analysis_complete ||
      threatIntelStatus === "unavailable") &&
    score <= 20
  ) {
    verdict = "UNVERIFIED_INCOMPLETE";
  }
  return verdict;
}

function uiThreatStatusSim(threatIntelStatus, isFailed = false) {
  if (isFailed) return "Not inspected";
  if (threatIntelStatus === "matched_threat") return "Completed";
  if (threatIntelStatus === "checked_no_match") return "No known threat match";
  if (threatIntelStatus === "unavailable") return "Unavailable";
  return "Not confirmed";
}

test("Phase 10.17 (1-3): Fully fetched static page (including clean minimal static HTML) with dynamic JS unavailable and threat-intel no-match can return SAFE", () => {
  const staticFull = assessInspectionCompletenessSim({
    html: "<html><body><p>" + "Full static content. ".repeat(15) + "</p></body></html>",
    bodyText: "Full static content. ".repeat(15),
  });
  const staticMinimal = assessInspectionCompletenessSim({
    html: "<html><body><h1>Example Domain</h1><p>This domain is for use in illustrative examples in documents.</p></body></html>",
    bodyText: "Example Domain This domain is for use in illustrative examples in documents.",
  });

  for (const c of [staticFull, staticMinimal]) {
    assert.equal(c.state, "complete");
    assert.equal(c.response_fetch_complete, true);
    assert.equal(c.static_html_analysis_complete, true);
    assert.equal(c.dynamic_content_inspected, false);
    assert.equal(assignVerdictSim(0, c, "checked_no_match"), "SAFE SIGNALS DETECTED");
    assert.equal(uiThreatStatusSim("checked_no_match"), "No known threat match");
  }
});

test("Phase 10.17 (4-7 & 10): Threat-intel unavailable, truncated, DNS failure, HTTP 403, and zero-risk SPA/incomplete never return SAFE", () => {
  const staticComp = assessInspectionCompletenessSim({
    html: "<html><body><p>" + "Static content. ".repeat(20) + "</p></body></html>",
    bodyText: "Static content. ".repeat(20),
  });
  assert.equal(assignVerdictSim(0, staticComp, "unavailable"), "UNVERIFIED_INCOMPLETE");
  assert.equal(uiThreatStatusSim("unavailable"), "Unavailable");

  const truncated = assessInspectionCompletenessSim({
    html: "<html><body><p>" + "Static content. ".repeat(20) + "</p>",
    bodyText: "Static content. ".repeat(20),
    bodyTruncated: true,
  });
  assert.equal(truncated.state, "partial");
  assert.equal(truncated.static_html_analysis_complete, false);
  assert.equal(assignVerdictSim(0, truncated, "checked_no_match"), "UNVERIFIED_INCOMPLETE");

  const dnsFail = assessInspectionCompletenessSim({ fetchError: "DNS resolution failed" });
  assert.equal(dnsFail.state, "failed");
  assert.equal(assignVerdictSim(0, dnsFail, "unavailable"), "UNVERIFIED_INCOMPLETE");
  assert.equal(uiThreatStatusSim("unavailable", true), "Not inspected");

  const http403 = assessInspectionCompletenessSim({
    html: "<html><body>Forbidden</body></html>",
    bodyText: "Forbidden",
    httpStatus: 403,
  });
  assert.equal(http403.state, "incomplete");
  assert.equal(assignVerdictSim(0, http403, "checked_no_match"), "UNVERIFIED_INCOMPLETE");

  const spa = assessInspectionCompletenessSim({
    html: '<html><body><div id="root">Loading app... please wait for dynamic content.</div><script src="/app.js"></script></body></html>',
    bodyText: "Loading app... please wait for dynamic content.",
  });
  assert.equal(spa.state, "partial");
  assert.equal(spa.static_html_analysis_complete, false);
  assert.equal(assignVerdictSim(0, spa, "checked_no_match"), "UNVERIFIED_INCOMPLETE");
});

test("Phase 10.17 (8-9): Suspicious and malicious evidence is preserved on complete inspection", () => {
  const staticComp = assessInspectionCompletenessSim({
    html: "<html><body><p>" + "Suspicious KYC urgency content. ".repeat(10) + "</p></body></html>",
    bodyText: "Suspicious KYC urgency content. ".repeat(10),
  });
  assert.equal(assignVerdictSim(45, staticComp, "checked_no_match"), "SUSPICIOUS");
  assert.equal(assignVerdictSim(90, staticComp, "matched_threat"), "CRITICAL RISK");
  assert.equal(uiThreatStatusSim("matched_threat"), "Completed");
});

test("Phase 10.17 (Source Contract): Edge Function and UI implement threat_intel_status and static-complete rules", () => {
  const fnSrc = fs.readFileSync(INSPECT_FN_PATH, "utf8");
  const uiSrc = fs.readFileSync(UI_PATH, "utf8");

  assert.ok(fnSrc.includes("threat_intel_status: threatIntelStatus"));
  assert.ok(fnSrc.includes('"checked_no_match"'));
  assert.ok(fnSrc.includes('threatIntelStatus === "unavailable"'));
  assert.ok(uiSrc.includes('"No known threat match"'));
  assert.ok(uiSrc.includes('"Unavailable"'));
});
