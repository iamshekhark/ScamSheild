const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(__dirname, "..", relPath), "utf8");
}

test("Phase 8.8 (4): Obsolete extension backend settings are removed from popup UI", () => {
  const popupHtml = readRepoFile("extension/popup.html");
  assert.equal(popupHtml.includes("setting-engine"), false);
  assert.equal(popupHtml.includes("setting-supabase-url"), false);
  assert.equal(popupHtml.includes("setting-supabase-anon-key"), false);
  assert.equal(popupHtml.includes("setting-dashboard-url"), false);
});

test("Phase 8.8 (5): Try Samples are completely removed from user-facing extension and dashboard UI", () => {
  const popupHtml = readRepoFile("extension/popup.html");
  const popupJs = readRepoFile("extension/popup.js");
  const emailProt = readRepoFile("dashboard/src/components/EmailProtection.tsx");

  assert.equal(/Try a sample/i.test(popupHtml), false);
  assert.equal(/data-sample-/i.test(popupHtml), false);
  assert.equal(/data-sample-/i.test(popupJs), false);
  assert.equal(/Quick Samples/i.test(emailProt), false);
  assert.equal(/applySample/i.test(emailProt), false);
});

test("Phase 8.8 (3): Broken docs/OAUTH_SETUP_GUIDE.md alert and placeholder are removed from EmailConnections", () => {
  const emailConn = readRepoFile("dashboard/src/components/EmailConnections.tsx");
  assert.equal(emailConn.includes("Refer to docs/OAUTH_SETUP_GUIDE.md"), false);
  assert.equal(emailConn.includes("(REMOVE THIS)"), false);
});

test("Phase 8.8 (6 & 7): Verified-only display and confidence rules avoid fallback/unverified badges", () => {
  const inspectorTsx = readRepoFile("dashboard/src/components/WebsiteInspector.tsx");
  const popupJs = readRepoFile("extension/popup.js");

  assert.equal(inspectorTsx.includes("Unavailable (Fallback)"), false);
  assert.equal(inspectorTsx.includes("Unavailable (No ML executed)"), false);
  assert.equal(inspectorTsx.includes("UNVERIFIED · UNREVIEWED"), false);
  assert.ok(inspectorTsx.includes("Analysis performed using deterministic security rules."));
  assert.ok(inspectorTsx.includes("Verification is not available for this result."));

  assert.equal(popupJs.includes("Confidence: Unavailable"), false);
  assert.equal(popupJs.includes("Verified · "), false);
});

test("Phase 8.8 (8): inspect-website supports safe SPA shell metadata & honest incomplete classification", () => {
  const inspectTs = readRepoFile("supabase/functions/inspect-website/index.ts");
  assert.ok(inspectTs.includes("spaShellDetected"));
  assert.ok(inspectTs.includes("metaDescription"));
  assert.ok(inspectTs.includes("og:title"));
  assert.ok(inspectTs.includes("Client-side JavaScript SPA shell detected"));
});

test("Phase 8.8 (1): CORS helper allows localhost preview ports and structured error helper exists", () => {
  const corsTs = readRepoFile("supabase/functions/_shared/cors.ts");
  const supaTs = readRepoFile("dashboard/src/lib/supabase.ts");
  assert.ok(corsTs.includes("x-extension-device-token"));
  assert.ok(corsTs.includes("parsed.hostname === \"localhost\""));
  assert.ok(supaTs.includes("invokeEdgeFunction"));
  assert.ok(supaTs.includes("FUNCTION_NOT_DEPLOYED"));
  assert.ok(supaTs.includes("EXTENSION_REVOKED"));
});
