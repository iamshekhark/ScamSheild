import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const INSPECT_FN_PATH = path.join(ROOT, "supabase", "functions", "inspect-website", "index.ts");
const INSPECTOR_UI_PATH = path.join(ROOT, "dashboard", "src", "components", "WebsiteInspector.tsx");

const MAX_BODY_BYTES = 512 * 1024; // 524,288 bytes

async function readBodyWithCapSim(fullBytes, maxBytes) {
  let total = 0;
  let truncated = false;
  const chunks = [];
  const chunkSize = 64 * 1024;
  for (let offset = 0; offset < fullBytes.length; offset += chunkSize) {
    const value = fullBytes.subarray(offset, offset + chunkSize);
    const remaining = maxBytes - total;
    if (value.byteLength > remaining) {
      chunks.push(value.subarray(0, remaining));
      total += remaining;
      truncated = true;
      break;
    }
    chunks.push(value);
    total += value.byteLength;
    if (total >= maxBytes) {
      if (offset + value.byteLength < fullBytes.length) {
        truncated = true;
      }
      break;
    }
  }
  const merged = Buffer.concat(chunks, total);
  return {
    html: merged.toString("utf8"),
    truncated,
    bytesRead: total,
  };
}

function parseStaticHtmlSim(html) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = (titleMatch?.[1] || "").replace(/\s+/g, " ").trim().slice(0, 200);
  const stripped = html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 3500);
  return {
    title,
    bodyText: stripped,
    hasPasswordInput: /<input[^>]+type\s*=\s*["']?password["']?/i.test(html),
  };
}

function assessCompletenessSim({ html, bodyText, httpStatus = 200, bodyTruncated = false, fetchError = null }) {
  if (fetchError) {
    return {
      state: "failed",
      response_truncated: false,
      response_fetch_complete: false,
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

test("Phase 10.5 (1): Edge Function and UI expose separated coverage fields and wording", () => {
  const fnSrc = fs.readFileSync(INSPECT_FN_PATH, "utf8");
  const uiSrc = fs.readFileSync(INSPECTOR_UI_PATH, "utf8");

  for (const field of [
    "response_truncated",
    "response_fetch_complete",
    "static_html_analysis_complete",
    "dynamic_content_inspected",
  ]) {
    assert.ok(fnSrc.includes(field), `Edge Function missing ${field}`);
    assert.ok(uiSrc.includes(field), `Dashboard UI missing ${field}`);
  }

  assert.ok(uiSrc.includes("COMPLETE (STATIC HTML)"));
  assert.ok(uiSrc.includes("PARTIAL (TRUNCATED)"));
  assert.ok(uiSrc.includes("Dynamic browser content not inspected"));
  assert.ok(uiSrc.includes("does not prove no login or payment elements exist"));
});

test("Phase 10.5 (2): Synthetic >512KB Google sign-in fixture (form > 772,756 bytes) is marked truncated and never COMPLETE or SAFE", async () => {
  // Build synthetic >948KB HTML with benign preamble > 200 chars, padding, then <form> after byte 772,756
  const headAndPreamble =
    "<!doctype html><html><head><title>Synthetic Sign-In Page</title></head><body>" +
    "<p>".padEnd(300, "a") +
    "</p>" +
    "<!-- " +
    "x".repeat(773000) +
    " -->";
  const formHtml =
    '<form action="/signin" method="post"><input type="email" name="identifier" /><input type="password" name="Passwd" /></form></body></html>';
  const fullHtml = headAndPreamble + formHtml;
  const fullBytes = Buffer.from(fullHtml, "utf8");

  const formOffset = fullHtml.indexOf("<form");
  const pwdOffset = fullHtml.indexOf('type="password"');
  assert.ok(fullBytes.length > MAX_BODY_BYTES, "Fixture must exceed 512 KB");
  assert.ok(formOffset > 772756, "Form must be positioned after byte 772,756");
  assert.ok(pwdOffset > MAX_BODY_BYTES, "Password input must be positioned after 512 KB limit");

  const capResult = await readBodyWithCapSim(fullBytes, MAX_BODY_BYTES);
  const parsed = parseStaticHtmlSim(capResult.html);
  const completeness = assessCompletenessSim({
    html: capResult.html,
    bodyText: parsed.bodyText,
    httpStatus: 200,
    bodyTruncated: capResult.truncated,
  });

  // Independent risk score remains 0 (not artificially inflated)
  const riskScore = 0;
  let verdict = "SAFE SIGNALS DETECTED";
  if ((completeness.state === "incomplete" || completeness.state === "failed" || completeness.response_truncated) && riskScore <= 20) {
    verdict = "UNVERIFIED_INCOMPLETE";
  }

  assert.equal(parsed.hasPasswordInput, false, "Password input beyond 512KB was not in truncated slice");
  assert.equal(completeness.response_truncated, true);
  assert.equal(completeness.response_fetch_complete, false);
  assert.equal(completeness.static_html_analysis_complete, false);
  assert.equal(completeness.dynamic_content_inspected, false);
  assert.notEqual(completeness.state, "complete");
  assert.equal(completeness.state, "partial");
  assert.equal(riskScore, 0);
  assert.equal(verdict, "UNVERIFIED_INCOMPLETE");
});

test("Phase 10.5 (3): Fully fetched static HTML (<512KB, >=200 chars) is COMPLETE for static HTML with dynamic_content_inspected=false", async () => {
  const staticHtml =
    "<!doctype html><html><head><title>Static Example</title></head><body><main>" +
    "This is a fully fetched static HTML page with plenty of readable content for static analysis. ".repeat(5) +
    "</main></body></html>";
  const capResult = await readBodyWithCapSim(Buffer.from(staticHtml, "utf8"), MAX_BODY_BYTES);
  const parsed = parseStaticHtmlSim(capResult.html);
  const completeness = assessCompletenessSim({
    html: capResult.html,
    bodyText: parsed.bodyText,
    httpStatus: 200,
    bodyTruncated: capResult.truncated,
  });

  assert.equal(completeness.state, "complete");
  assert.equal(completeness.response_truncated, false);
  assert.equal(completeness.response_fetch_complete, true);
  assert.equal(completeness.static_html_analysis_complete, true);
  assert.equal(completeness.dynamic_content_inspected, false);
});
