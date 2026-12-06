import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const UI_PATH = path.join(ROOT, "dashboard", "src", "components", "WebsiteInspector.tsx");

function buildInspectionCoverageBreakdownSim(report) {
  const isFailed = report.status === "unable_to_inspect" || report.inspection_completeness === "failed" || Boolean(report.error);
  const httpStatus = report.domain_info?.http_status;

  const reachability = isFailed
    ? "Failed"
    : typeof httpStatus === "number" && httpStatus > 0
      ? httpStatus >= 400
        ? "Partial"
        : "Completed"
      : "Not inspected";

  const httpsStatus = isFailed
    ? "Failed"
    : typeof report.domain_info?.is_https === "boolean"
      ? "Completed"
      : "Not inspected";

  const redirectHandling = isFailed
    ? "Failed"
    : Array.isArray(report.redirects) && Boolean(report.final_url)
      ? "Completed"
      : "Not inspected";

  const hasConfirmedThreatIntelEvidence =
    Array.isArray(report.sections?.url_domain) &&
    report.sections.url_domain.some((f) => f.what === "KNOWN_THREAT_INTEL" || /threat\s*intelligence/i.test(f.source || ""));

  const staticUrlAndThreatIntel = isFailed
    ? "Not inspected"
    : hasConfirmedThreatIntelEvidence
      ? "Completed"
      : "Not confirmed";

  const hasNegativeStaticEvidence =
    report.static_html_analysis_complete === false ||
    report.response_truncated === true ||
    report.response_fetch_complete === false;

  const staticHtmlAnalysis = isFailed
    ? "Failed"
    : report.response_truncated === true ||
        report.inspection_completeness === "partial" ||
        (report.inspection_completeness === "complete" && report.static_html_analysis_complete === false)
      ? "Partial"
      : report.static_html_analysis_complete === true &&
          !hasNegativeStaticEvidence &&
          (report.inspection_completeness === "complete" || report.inspection_completeness === undefined)
        ? "Completed"
        : "Not inspected";

  const dynamicJsContent = report.dynamic_content_inspected === true ? "Completed" : "Not inspected";

  return [
    { label: "Website reachability", status: reachability },
    { label: "HTTPS status", status: httpsStatus },
    { label: "Redirect handling", status: redirectHandling },
    { label: "Static URL and threat-intelligence checks", status: staticUrlAndThreatIntel },
    { label: "Static HTML analysis", status: staticHtmlAnalysis },
    { label: "Dynamic JavaScript-rendered content", status: dynamicJsContent },
  ];
}

function classifyIncompleteExplanationSim(report) {
  const reason = report.completeness_reason || report.error || "";
  const httpStatus = report.domain_info?.http_status;

  if (report.status === "unable_to_inspect" || report.inspection_completeness === "failed" || Boolean(report.error)) {
    return {
      category: "fetch_failed",
      headline: "Website could not be reached for inspection.",
      detail: reason,
    };
  }

  if (httpStatus === 401 || httpStatus === 403 || Boolean(report.challenge_detected)) {
    return {
      category: "access_restricted",
      headline: "Server responded, but access to page content was restricted.",
      detail: reason,
    };
  }

  if (typeof httpStatus === "number" && httpStatus >= 400) {
    return {
      category: "http_error",
      headline: `Server responded with HTTP ${httpStatus}:`,
      detail: reason,
    };
  }

  if (
    report.verdict === "UNVERIFIED_INCOMPLETE" ||
    report.inspection_completeness === "partial" ||
    report.inspection_completeness === "incomplete" ||
    report.response_truncated
  ) {
    const headline = report.response_truncated
      ? "Reachable, but response was truncated:"
      : /\b(?:spa|javascript|script-loader)\b/i.test(reason)
        ? "Reachable, but minimally inspectable / JavaScript-rendered:"
        : "Reachable, but static content was insufficient for full verification:";
    return { category: "reachable_minimal_or_dynamic", headline, detail: reason };
  }

  return { category: "complete", headline: "Static HTML inspection complete:", detail: reason };
}

function statusOf(items, label) {
  return items.find((i) => i.label === label)?.status;
}

test("Phase 10.13B (1): Complete static HTML page with unconfirmed vs confirmed threat-intel evidence", () => {
  const base = {
    status: "completed",
    verdict: "SAFE SIGNALS DETECTED",
    risk_score: 0,
    inspection_completeness: "complete",
    completeness_reason: "Static HTML response fully fetched and parsed.",
    response_truncated: false,
    response_fetch_complete: true,
    static_html_analysis_complete: true,
    dynamic_content_inspected: false,
    final_url: "https://static.example/",
    domain_info: { domain: "static.example", http_status: 200, is_https: true },
    redirects: [],
    sections: { url_domain: [] },
  };
  const covUnconfirmed = buildInspectionCoverageBreakdownSim(base);
  assert.equal(statusOf(covUnconfirmed, "Static HTML analysis"), "Completed");
  assert.equal(statusOf(covUnconfirmed, "Static URL and threat-intelligence checks"), "Not confirmed");
  assert.equal(statusOf(covUnconfirmed, "Dynamic JavaScript-rendered content"), "Not inspected");

  const withThreat = {
    ...base,
    sections: { url_domain: [{ what: "KNOWN_THREAT_INTEL", source: "threat_intelligence" }] },
  };
  const covConfirmed = buildInspectionCoverageBreakdownSim(withThreat);
  assert.equal(statusOf(covConfirmed, "Static URL and threat-intelligence checks"), "Completed");
});

test("Phase 10.13B (2): Minimal static HTML, SPA shell, and truncated response", () => {
  const minimal = {
    status: "completed",
    verdict: "UNVERIFIED_INCOMPLETE",
    risk_score: 0,
    inspection_completeness: "partial",
    completeness_reason: "HTTP response succeeded with limited readable content (< 200 characters); static HTML coverage is partial.",
    response_truncated: false,
    static_html_analysis_complete: false,
    dynamic_content_inspected: false,
    final_url: "https://minimal.example/",
    domain_info: { domain: "minimal.example", http_status: 200, is_https: true },
    redirects: [],
    sections: { url_domain: [] },
  };
  assert.equal(classifyIncompleteExplanationSim(minimal).headline, "Reachable, but static content was insufficient for full verification:");
  assert.equal(statusOf(buildInspectionCoverageBreakdownSim(minimal), "Static HTML analysis"), "Partial");

  const spa = {
    ...minimal,
    inspection_completeness: "incomplete",
    completeness_reason: "Client-side JavaScript SPA shell detected (< 40 characters).",
  };
  assert.equal(classifyIncompleteExplanationSim(spa).headline, "Reachable, but minimally inspectable / JavaScript-rendered:");
  assert.equal(statusOf(buildInspectionCoverageBreakdownSim(spa), "Static HTML analysis"), "Not inspected");

  const truncated = {
    ...minimal,
    response_truncated: true,
    response_fetch_complete: false,
    completeness_reason: "HTTP response exceeded 512 KB cap.",
  };
  assert.equal(classifyIncompleteExplanationSim(truncated).headline, "Reachable, but response was truncated:");
  assert.equal(statusOf(buildInspectionCoverageBreakdownSim(truncated), "Static HTML analysis"), "Partial");
});

test("Phase 10.13B (3): HTTP 403, HTTP 404/429/500, and DNS/fetch failures are distinctly explained", () => {
  const http403 = {
    status: "completed",
    verdict: "UNVERIFIED_INCOMPLETE",
    risk_score: 0,
    inspection_completeness: "incomplete",
    completeness_reason: "HTTP 403 prevented full content retrieval.",
    challenge_detected: true,
    static_html_analysis_complete: false,
    dynamic_content_inspected: false,
    final_url: "https://restricted.example/",
    domain_info: { domain: "restricted.example", http_status: 403, is_https: true },
    redirects: [],
    sections: { url_domain: [] },
  };
  const exp403 = classifyIncompleteExplanationSim(http403);
  assert.equal(exp403.category, "access_restricted");
  assert.equal(exp403.headline, "Server responded, but access to page content was restricted.");
  assert.equal(statusOf(buildInspectionCoverageBreakdownSim(http403), "Website reachability"), "Partial");

  for (const code of [404, 429, 500]) {
    const httpErr = {
      status: "completed",
      verdict: "UNVERIFIED_INCOMPLETE",
      risk_score: 0,
      inspection_completeness: "incomplete",
      completeness_reason: `HTTP ${code} error.`,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
      final_url: "https://err.example/",
      domain_info: { domain: "err.example", http_status: code, is_https: true },
      redirects: [],
      sections: { url_domain: [] },
    };
    const expErr = classifyIncompleteExplanationSim(httpErr);
    assert.equal(expErr.category, "http_error");
    assert.equal(expErr.headline, `Server responded with HTTP ${code}:`);
  }

  const dnsFail = {
    status: "unable_to_inspect",
    verdict: "UNABLE TO INSPECT",
    risk_score: null,
    error: "DNS resolution failed for target host.",
  };
  const expDns = classifyIncompleteExplanationSim(dnsFail);
  assert.equal(expDns.category, "fetch_failed");
  assert.equal(expDns.headline, "Website could not be reached for inspection.");
  assert.equal(statusOf(buildInspectionCoverageBreakdownSim(dnsFail), "Website reachability"), "Failed");
});

test("Phase 10.13B (4): Contradictory and missing completeness fields never mark Static HTML analysis Completed", () => {
  const contradictoryFlag = {
    status: "completed",
    verdict: "UNVERIFIED_INCOMPLETE",
    inspection_completeness: "complete",
    static_html_analysis_complete: false,
    response_truncated: false,
    final_url: "https://c1.example/",
    domain_info: { domain: "c1.example", http_status: 200, is_https: true },
    redirects: [],
  };
  assert.notEqual(statusOf(buildInspectionCoverageBreakdownSim(contradictoryFlag), "Static HTML analysis"), "Completed");
  assert.equal(statusOf(buildInspectionCoverageBreakdownSim(contradictoryFlag), "Static HTML analysis"), "Partial");

  const contradictoryTruncated = {
    status: "completed",
    verdict: "UNVERIFIED_INCOMPLETE",
    inspection_completeness: "complete",
    static_html_analysis_complete: true,
    response_truncated: true,
    final_url: "https://c2.example/",
    domain_info: { domain: "c2.example", http_status: 200, is_https: true },
    redirects: [],
  };
  assert.notEqual(statusOf(buildInspectionCoverageBreakdownSim(contradictoryTruncated), "Static HTML analysis"), "Completed");
  assert.equal(statusOf(buildInspectionCoverageBreakdownSim(contradictoryTruncated), "Static HTML analysis"), "Partial");

  const missingFields = {
    status: "completed",
    verdict: "UNVERIFIED_INCOMPLETE",
    final_url: "https://missing.example/",
    domain_info: { domain: "missing.example", http_status: 200, is_https: true },
    redirects: [],
  };
  assert.notEqual(statusOf(buildInspectionCoverageBreakdownSim(missingFields), "Static HTML analysis"), "Completed");
  assert.equal(statusOf(buildInspectionCoverageBreakdownSim(missingFields), "Static HTML analysis"), "Not inspected");
});

test("Phase 10.13B (5): WebsiteInspector.tsx removes redundant completeness_reason and preserves required notices", () => {
  const uiSrc = fs.readFileSync(UI_PATH, "utf8");
  assert.ok(uiSrc.includes("Server responded, but access to page content was restricted."));
  assert.ok(uiSrc.includes("Website could not be reached for inspection."));
  assert.ok(uiSrc.includes('"Not confirmed"'));
  assert.ok(
    uiSrc.includes("0/100 means no risk indicators were observed in the inspected content. It does not mean the website has been verified safe.")
  );
  assert.ok(uiSrc.includes("Incomplete inspections are never treated as malicious solely due to missing content."));
  assert.ok(!uiSrc.includes("Inspection Completeness Notice ({report.inspection_completeness}):"));
});
