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

const dash = loadShadowDashboardHelpers();

test("UX-01: All 9 operational DB & Bridge states are explicitly defined and distinct", () => {
  const emptyStats = dash.computeShadowMetrics([], []);

  // A. CONNECTED — DATA AVAILABLE
  const obsExecuted = [
    {
      observation_id: "obs_1",
      registrable_domain: "example.com",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 5.2,
      created_at: "2026-11-26T10:00:00Z",
      url_model_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_1_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_2_output: { status: "executed", predicted_label: "legitimate", calibrated_probability: 0.05 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "controlled_staging" },
    },
  ];
  const statsExec = dash.computeShadowMetrics(obsExecuted, []);
  const sA = dash.deriveOperationalStates("ready", statsExec, true);
  assert.equal(sA.dbState, "CONNECTED — DATA AVAILABLE");
  assert.equal(sA.bridgeState, "BRIDGE CONNECTED");
  assert.equal(sA.isDbConnected, true);

  // B. CONNECTED — NO OBSERVATIONS
  const sB = dash.deriveOperationalStates("empty", emptyStats, false);
  assert.equal(sB.dbState, "CONNECTED — NO OBSERVATIONS");
  assert.equal(sB.bridgeState, "BRIDGE NOT CONFIGURED");
  assert.equal(sB.isDbConnected, true);

  // C. SUPABASE NOT CONFIGURED
  const sC1 = dash.deriveOperationalStates("supabase_unconfigured", emptyStats, false);
  const sC2 = dash.deriveOperationalStates("staging_unconfigured", emptyStats, false);
  assert.equal(sC1.dbState, "SUPABASE NOT CONFIGURED");
  assert.equal(sC2.dbState, "SUPABASE NOT CONFIGURED");
  assert.equal(sC1.isDbConnected, false);

  // D. AUTHENTICATION REQUIRED
  const sD = dash.deriveOperationalStates("auth_required", emptyStats, false);
  assert.equal(sD.dbState, "AUTHENTICATION REQUIRED");
  assert.equal(sD.isDbConnected, false);

  // E. PERMISSION DENIED
  const sE = dash.deriveOperationalStates("rls_denied", emptyStats, false);
  assert.equal(sE.dbState, "PERMISSION DENIED");
  assert.equal(sE.isDbConnected, false);

  // F. DATABASE ERROR
  const sF1 = dash.deriveOperationalStates("error", emptyStats, false);
  const sF2 = dash.deriveOperationalStates("schema_missing", emptyStats, false);
  assert.equal(sF1.dbState, "DATABASE ERROR");
  assert.equal(sF2.dbState, "DATABASE ERROR");
  assert.equal(sF1.isDbConnected, false);

  // G. BRIDGE NOT CONFIGURED (observations recorded without bridge URL/token)
  const obsNoBridge = [
    {
      observation_id: "obs_nobridge",
      registrable_domain: "example.org",
      disagreement_category: "missing_evidence",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 0,
      created_at: "2026-11-26T10:05:00Z",
      url_model_output: { status: "unavailable", reason: "bridge_not_configured" },
      website_v1_1_output: { status: "unavailable", reason: "bridge_not_configured" },
      website_v1_2_output: { status: "unavailable", reason: "bridge_not_configured" },
      evidence_provenance: { bridge_status: "unavailable", campaign_source: "authorized_public" },
    },
  ];
  const statsNoBridge = dash.computeShadowMetrics(obsNoBridge, []);
  const sG = dash.deriveOperationalStates("ready", statsNoBridge, false);
  assert.equal(sG.bridgeState, "BRIDGE NOT CONFIGURED");

  // H. BRIDGE UNAVAILABLE (timeout / unreachable)
  const obsTimeout = [
    {
      observation_id: "obs_timeout",
      registrable_domain: "timeout.example",
      disagreement_category: "missing_evidence",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 0,
      created_at: "2026-11-26T10:06:00Z",
      url_model_output: { status: "unavailable", reason: "bridge_timeout" },
      website_v1_1_output: { status: "unavailable", reason: "bridge_timeout" },
      website_v1_2_output: { status: "unavailable", reason: "bridge_timeout" },
      evidence_provenance: { bridge_status: "timeout", campaign_source: "authorized_public" },
    },
  ];
  const statsTimeout = dash.computeShadowMetrics(obsTimeout, []);
  const sH = dash.deriveOperationalStates("ready", statsTimeout, true);
  assert.equal(sH.bridgeState, "BRIDGE UNAVAILABLE");

  // I. MODEL EXECUTION UNAVAILABLE (bridge reachable/responded, but inference failed)
  const obsExecFailed = [
    {
      observation_id: "obs_inf_fail",
      registrable_domain: "inffail.example",
      disagreement_category: "missing_evidence",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 0,
      created_at: "2026-11-26T10:07:00Z",
      url_model_output: { status: "unavailable" },
      website_v1_1_output: { status: "unavailable" },
      website_v1_2_output: { status: "unavailable" },
      evidence_provenance: { bridge_status: "invalid_response", campaign_source: "synthetic_fixture" },
    },
  ];
  const statsExecFail = dash.computeShadowMetrics(obsExecFailed, []);
  const sI = dash.deriveOperationalStates("ready", statsExecFail, true);
  assert.equal(sI.bridgeState, "MODEL EXECUTION UNAVAILABLE");
});

test("UX-02: Misleading labels replaced and top hierarchy + Retry + Provenance + Privacy enforced", () => {
  assert.doesNotMatch(dash.fullSrc, />\s*OK:\s*\{stats\.bridgeOk\}/);
  assert.match(dash.fullSrc, /No bridge execution records available\./);
  assert.match(dash.fullSrc, /No observations collected yet\./);
  assert.match(dash.fullSrc, /Data unavailable because database access failed\./);
  assert.match(dash.fullSrc, /Model execution not attempted/);
  assert.match(dash.fullSrc, /Last Successful Refresh/);
  assert.match(dash.fullSrc, /Last Observation Timestamp/);
  assert.match(dash.fullSrc, /Retry Query/);
  assert.match(dash.fullSrc, /setLastRefreshAt\(new Date\(\)\.toISOString\(\)\)/);

  // Privacy: never display secrets/tokens/raw HTML
  assert.doesNotMatch(dash.fullSrc, /SUPABASE_SERVICE_ROLE_KEY|SHADOW_BRIDGE_TOKEN/);
});

test("UX-03: Provenance categories (staging, real-world, synthetic, historical) are separated accurately", () => {
  const obs = [
    {
      observation_id: "o1",
      registrable_domain: "a.com",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 2,
      created_at: "2026-11-26T09:00:00Z",
      url_model_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_1_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_2_output: { status: "executed", predicted_label: "legitimate", calibrated_probability: 0.1 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "controlled_staging" },
    },
    {
      observation_id: "o2",
      registrable_domain: "b.com",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 3,
      created_at: "2026-11-26T09:05:00Z",
      url_model_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_1_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_2_output: { status: "executed", predicted_label: "legitimate", calibrated_probability: 0.2 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "authorized_public" },
    },
    {
      observation_id: "o3",
      registrable_domain: "c.com",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 4,
      created_at: "2026-11-26T09:10:00Z",
      url_model_output: { status: "executed", predicted_label: "malicious" },
      website_v1_1_output: { status: "executed", predicted_label: "phishing" },
      website_v1_2_output: { status: "executed", predicted_label: "phishing", calibrated_probability: 0.9 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "synthetic_fixture" },
    },
    {
      observation_id: "o4",
      registrable_domain: "d.com",
      disagreement_category: "agreement",
      inspection_completeness: "complete",
      html_dom_extraction_status: "ok",
      model_latency_ms: 5,
      created_at: "2026-11-26T09:15:00Z",
      url_model_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_1_output: { status: "executed", predicted_label: "legitimate" },
      website_v1_2_output: { status: "executed", predicted_label: "legitimate", calibrated_probability: 0.15 },
      evidence_provenance: { bridge_status: "ok", campaign_source: "historical" },
    },
  ];
  const m = dash.computeShadowMetrics(obs, []);
  assert.equal(m.provStaging, 1);
  assert.equal(m.provPublic, 1);
  assert.equal(m.provSynthetic, 1);
  assert.equal(m.provHistorical, 1);
  assert.equal(m.lastObservationAt, "2026-11-26T09:15:00Z");
});
