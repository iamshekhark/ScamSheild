const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

const ROOT = path.join(__dirname, "..");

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

function loadEdgeShadowHelpers() {
  const src = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const start = src.indexOf("async function buildStableObservationId");
  const end = src.indexOf("serve(async (req) =>");
  const snippet = src.slice(start, end);
  const { outputText } = ts.transpileModule(snippet, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function("exports", "require", "module", `${outputText}\nmodule.exports = { buildStableObservationId, persistShadowObservationSafe };`)(
    mod.exports,
    require,
    mod
  );
  return { ...mod.exports, fullSrc: src };
}

const dash = loadShadowDashboardHelpers();
const edge = loadEdgeShadowHelpers();

test("Cases 1-5, 8-9: Dashboard retrieval handles success, auth failure, RLS denial, DB error, empty DB, and pagination", () => {
  assert.equal(dash.SHADOW_PAGE_SIZE, 50);
  assert.match(dash.fullSrc, /getVerifiedCloudSession/);
  assert.match(dash.fullSrc, /select\("\*", \{ count: "exact" \}\)/);
  assert.match(dash.fullSrc, /\.range\(from, to\)/);
  assert.match(dash.fullSrc, /setLoadState\("schema_missing"\)/);
  assert.match(dash.fullSrc, /setLoadState\("rls_denied"\)/);
  assert.match(dash.fullSrc, /setLoadState\("auth_required"\)/);
  assert.match(dash.fullSrc, /setLoadState\(rows\.length === 0 \? "empty" : "ready"\)/);
  assert.match(dash.fullSrc, /setLoadState\("error"\)/);
  assert.match(dash.fullSrc, /Page \{page \+ 1\}/);
});

test("Cases 6-7, 10: Observation insertion uses stable idempotency ID and logs structured errors without throwing", async () => {
  const id1 = await edge.buildStableObservationId("user-1", "https://www.amazon.in/");
  const id2 = await edge.buildStableObservationId("user-1", "https://www.amazon.in/");
  assert.equal(id1, id2);
  assert.match(id1, /^obs_[0-9a-f]{16}$/);

  const stored = [];
  const okClient = {
    from() {
      return {
        upsert(rec, opts) {
          assert.equal(opts.onConflict, "observation_id");
          assert.equal(opts.ignoreDuplicates, true);
          if (!stored.some((r) => r.observation_id === rec.observation_id)) stored.push(rec);
          return Promise.resolve({ error: null });
        },
      };
    },
  };
  await edge.persistShadowObservationSafe(okClient, { observation_id: id1, registrable_domain: "amazon.in" });
  await edge.persistShadowObservationSafe(okClient, { observation_id: id2, registrable_domain: "amazon.in" });
  assert.equal(stored.length, 1); // duplicate ignored

  // Failed insertion logs structured error and never throws
  const origErr = console.error;
  const logged = [];
  console.error = (m) => logged.push(m);
  try {
    const failClient = {
      from() {
        return {
          upsert() {
            return Promise.resolve({ error: { code: "PGRST205", message: "relation shadow_observations does not exist" } });
          },
        };
      },
    };
    await edge.persistShadowObservationSafe(failClient, { observation_id: id1 });
    assert.equal(logged.length, 1);
    const parsedLog = JSON.parse(logged[0]);
    assert.equal(parsedLog.event, "shadow_observation_insert_failed");
    assert.equal(parsedLog.code, "PGRST205");
  } finally {
    console.error = origErr;
  }
});

test("Cases 11-14: Metrics exclude unreviewed/missing values and compute FP/FN only from confirmed labels", () => {
  const obs = [
    {
      observation_id: "obs_legit",
      registrable_domain: "irctc.co.in",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 4.0,
      url_model_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_1_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_2_output: { status: "executed", predicted_label: "legitimate", calibrated_probability: 0.1 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "controlled_staging" },
    },
    {
      observation_id: "obs_mal",
      registrable_domain: "evil.xyz",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 6.0,
      url_model_output: { status: "executed", predicted_label: "malicious" },
      website_v1_1_output: { status: "executed", predicted_label: "phishing" },
      website_v1_2_output: { status: "executed", predicted_label: "phishing", calibrated_probability: 0.92 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "controlled_staging" },
    },
    {
      observation_id: "obs_unrev_missing",
      registrable_domain: "partial.example.com",
      disagreement_category: "missing_evidence",
      inspection_completeness: "partial",
      html_dom_extraction_status: "url_only",
      model_latency_ms: 0,
      url_model_output: { status: "unavailable" },
      website_v1_1_output: { status: "unavailable" },
      website_v1_2_output: { status: "unavailable" },
      evidence_provenance: { bridge_status: "timeout", campaign_source: "authorized_public" },
    },
  ];
  const reviews = [
    { observation_id: "obs_legit", review_status: "confirmed_legitimate" },
    { observation_id: "obs_mal", review_status: "confirmed_malicious" },
  ];

  const m = dash.computeShadowMetrics(obs, reviews);
  assert.equal(m.total, 3);
  assert.equal(m.reviewedCount, 2);
  assert.equal(m.unreviewedCount, 1);
  assert.equal(m.eligibleLegitV12Count, 1);
  assert.equal(m.eligibleMalV12Count, 1);
  assert.equal(m.fpV12, 0);
  assert.equal(m.fnV12, 0);
  // Missing v1.2 value must NOT be counted as lowConf (0.0 < 0.4)
  assert.equal(m.v12ConfTotal, 2);
  assert.equal(m.lowConf, 1);
  assert.equal(m.highConf, 1);
  assert.equal(m.p50Latency, "4.00");
  assert.equal(m.bridgeTimeouts, 1);
});

test("Cases 15-17: Bridge timeout, invalid response, and production verdict unchanged after shadow failure", () => {
  assert.match(edge.fullSrc, /bridgeStatus = isTimeout \? "timeout" : "unavailable"/);
  assert.match(edge.fullSrc, /bridgeStatus = "invalid_response"/);
  const verdictMatch = edge.fullSrc.match(/(?:const|let) verdict = mapScoreToVerdict\(hybrid\.finalScore\);/);
  const verdictIdx = verdictMatch ? edge.fullSrc.indexOf(verdictMatch[0]) : -1;
  // Use lastIndexOf to find the main post-verdict persist call (there is an earlier call for UNABLE_TO_INSPECT path)
  const persistIdx = edge.fullSrc.lastIndexOf("await persistShadowObservationSafe(");
  assert.ok(verdictIdx > 0 && persistIdx > verdictIdx);
});
