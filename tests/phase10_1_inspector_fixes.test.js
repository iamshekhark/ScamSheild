const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

test("Phase 10.1 (P0.1): Incomplete inspection overrides SAFE SIGNALS DETECTED to UNVERIFIED_INCOMPLETE while preserving risk_score", () => {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const uiSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/WebsiteInspector.tsx"), "utf8");

  assert.match(fnSrc, /"UNVERIFIED_INCOMPLETE"/);
  const compIdx = fnSrc.indexOf("const completeness = assessInspectionCompleteness");
  const verdictIdx = fnSrc.indexOf("let verdict = mapScoreToVerdict(hybrid.finalScore);");
  assert.ok(compIdx > 0 && verdictIdx > compIdx, "completeness must be evaluated before assigning final verdict");
  assert.match(fnSrc, /if \(\(completeness\.state === "incomplete" \|\| completeness\.state === "failed"\) && hybrid\.finalScore <= 20\)\s*\{\s*verdict = "UNVERIFIED_INCOMPLETE";/);
  assert.match(fnSrc, /Inspection incomplete; insufficient evidence is not proof of maliciousness or safety\./);

  assert.match(uiSrc, /"UNVERIFIED_INCOMPLETE"/);
  assert.match(uiSrc, /case "UNVERIFIED_INCOMPLETE": return "#f59e0b"/);
  assert.match(uiSrc, /Insufficient evidence is not proof of maliciousness or safety/);
});

test("Phase 10.1 (P1.1): assertSafeTarget fails closed on DNS resolution failures without swallowing errors", () => {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  assert.match(fnSrc, /DNS resolution failed for target host; inspection failed closed without exposing internal details\./);
  assert.match(fnSrc, /if \(resolvedIps\.length === 0\)/);
  assert.match(fnSrc, /DNS resolution returned no routable addresses; inspection failed closed\./);
});

test("Phase 10.1 (P1.2): Threat intelligence evaluates both initial domain and validated redirect destination without duplicates", () => {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  assert.match(fnSrc, /const finalDomain = finalHost \? getRegistrableDomain\(finalHost\) : "";/);
  assert.match(fnSrc, /const threatDomainsToCheck = Array\.from\(new Set\(\[urlIntel\.normalizedDomain, finalDomain\]\.filter\(Boolean\)\)\);/);
  assert.match(fnSrc, /Redirect destination \(\$\{td\}\) matched verified threat intelligence/);
  assert.match(fnSrc, /Initial target \(\$\{td\}\) matched verified threat intelligence/);
});
