const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

test("Phase 5.4 SQL migration enforces RLS and prevents untrusted observation poisoning", () => {
  const sql = fs.readFileSync(
    path.join(ROOT, "supabase/migrations/20261126000000_phase5_4_shadow_observation.sql"),
    "utf8"
  );
  assert.match(sql, /ALTER TABLE public\.shadow_observations ENABLE ROW LEVEL SECURITY/);
  assert.match(sql, /ALTER TABLE public\.shadow_review_labels ENABLE ROW LEVEL SECURITY/);
  assert.match(sql, /CREATE POLICY "Users read own shadow observations"/);
  assert.doesNotMatch(sql, /CREATE POLICY .* ON public\.shadow_observations\s+FOR INSERT/i);
  assert.match(sql, /length\(trim\(evidence_notes\)\) >= 10/);
});

test("inspect-website logs shadow observations non-blockingly after verdict without raw HTML", () => {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const verdictMatch = fnSrc.match(/(?:const|let) verdict = mapScoreToVerdict\(hybrid\.finalScore\);/);
  const verdictIdx = verdictMatch ? fnSrc.indexOf(verdictMatch[0]) : -1;
  // persistShadowObservationSafe is called after verdict (the last call in the file is the main post-verdict one)
  const shadowIdx = fnSrc.lastIndexOf("await persistShadowObservationSafe(");
  assert.ok(verdictIdx > 0 && shadowIdx > verdictIdx, "Shadow logging must occur strictly after production verdict (uses upsert for idempotency)");
  assert.match(fnSrc, /raw_html_stored:\s*false/);
  assert.match(fnSrc, /pii_redacted:\s*true/);
  assert.match(fnSrc, /Shadow telemetry failure must never impact user inspection response/);
});

test("ShadowEvaluation.tsx and App.tsx integrate shadow metrics with explicit denominators", () => {
  const uiSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/ShadowEvaluation.tsx"), "utf8");
  const appSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/App.tsx"), "utf8");
  assert.match(uiSrc, /Shadow Mode Model Evaluation/);
  assert.match(uiSrc, /production_active: false/);
  assert.match(uiSrc, /Candidate predictions never affect blocking or user verdicts/);
  assert.match(uiSrc, /Observed prediction vs Reviewer-Confirmed Label/i);
  assert.match(appSrc, /ShadowEvaluation/);
  assert.match(appSrc, /"shadow-evaluation"/);
});
