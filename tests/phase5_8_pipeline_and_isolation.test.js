const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

test("Phase 5.8 inspect-website records distinct bridge failure states and html/url_only status", () => {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  assert.match(fnSrc, /auth_failure/);
  assert.match(fnSrc, /model_version_mismatch/);
  assert.match(fnSrc, /invalid_response/);
  assert.match(fnSrc, /bridge_insecure_url/);
  assert.match(fnSrc, /html_dom_extraction_status:\s*parsed\.bodyText\.length > 0 \? "ok" : "url_only"/);
});

test("Phase 5.8 ShadowEvaluation dashboard displays HTML/DOM, URL-only, and Unreviewed counts", () => {
  const uiSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/ShadowEvaluation.tsx"), "utf8");
  assert.match(uiSrc, /HTML\/DOM: \{stats\.htmlDomCount\}\/\{stats\.total\}/);
  assert.match(uiSrc, /URL-only: \{stats\.urlOnlyCount\}\/\{stats\.total\}/);
  assert.match(uiSrc, /Unreviewed: \{stats\.unreviewedCount\}/);
});
