const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(__dirname, "..", relPath), "utf8");
}

function loadShadowReviewer() {
  const ts = require("typescript");
  const transpile = (src) =>
    ts.transpileModule(src, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }
    }).outputText;

  const aiMod = { exports: {} };
  const aiJs = transpile(readRepoFile("supabase/functions/_shared/aiInsightsEngine.ts"));
  new Function("module", "exports", "require", aiJs)(aiMod, aiMod.exports, require);

  const revMod = { exports: {} };
  const revJs = transpile(readRepoFile("supabase/functions/_shared/shadowAiReviewer.ts"));
  const customRequire = (id) => (id === "./aiInsightsEngine.ts" ? aiMod.exports : require(id));
  new Function("module", "exports", "require", revJs)(revMod, revMod.exports, customRequire);
  return revMod.exports;
}

const SAMPLE_OBS = {
  observation_id: "obs_test_503",
  privacy_safe_url: "https://example.test/login",
  registrable_domain: "example.test",
  production_verdict: "SAFE SIGNALS DETECTED",
  production_score: 0,
  deterministic_rule_ids: [],
};

const VALID_STAGE_A = JSON.stringify({
  category: "LIKELY_LEGITIMATE",
  summary: "No malicious signals observed.",
  supporting_evidence: ["Clean domain"],
  contradicting_evidence: [],
  missing_evidence: [],
  limitations: [],
  certainty: "MEDIUM",
});

const VALID_STAGE_B = JSON.stringify({
  outcome: "AGREEMENT",
  explanation: "Stage A aligns with production verdict.",
  potential_error_type: "NONE",
  possible_model_weaknesses: [],
  recommended_follow_up: [],
});

function makeEnv(model = "gemini-2.5-flash") {
  const map = { GEMINI_API_KEY: "test_key_redacted", GEMINI_MODEL: model };
  return { get: (k) => map[k] };
}

function okGeminiRes(text) {
  return {
    ok: true,
    status: 200,
    headers: new Headers(),
    json: async () => ({
      candidates: [{ finishReason: "STOP", content: { parts: [{ text }] } }],
    }),
  };
}

function errGeminiRes(status, body = "", headers = {}) {
  return {
    ok: false,
    status,
    headers: new Headers(headers),
    text: async () => body,
  };
}

test("Phase 8.11 (B1): Stage A succeeds, Stage B returns 503 after 3 attempts -> preserves Stage A, marks RETRYABLE_FAILURE, no fake comparison", async () => {
  const { reviewShadowObservationWithGemini, __resetShadowReviewerStateForTests } = loadShadowReviewer();
  __resetShadowReviewerStateForTests();

  let call = 0;
  const fetchImpl = async () => {
    call += 1;
    if (call === 1) return okGeminiRes(VALID_STAGE_A);
    return errGeminiRes(503, "Service Unavailable");
  };

  const res = await reviewShadowObservationWithGemini(SAMPLE_OBS, "user1", {
    env: makeEnv(),
    fetchImpl,
    sleepImpl: async () => {},
  });

  assert.equal(call, 4); // 1 Stage A + 3 Stage B attempts (1 initial + 2 retries)
  assert.equal(res.ok, false);
  assert.equal(res.review_status, "partial");
  assert.equal(res.stage_a_ok, true);
  assert.equal(res.stage_b_ok, false);
  assert.equal(res.stage_b_status, "RETRYABLE_FAILURE");
  assert.equal(res.error_code, "GEMINI_SERVICE_UNAVAILABLE");
  assert.equal(res.review.independent_assessment.category, "LIKELY_LEGITIMATE");
  assert.equal(res.review.model_comparison, null);
});

test("Phase 8.11 (B2): Stage B succeeds after one 503 retry", async () => {
  const { reviewShadowObservationWithGemini, __resetShadowReviewerStateForTests } = loadShadowReviewer();
  __resetShadowReviewerStateForTests();

  let call = 0;
  const fetchImpl = async () => {
    call += 1;
    if (call === 1) return okGeminiRes(VALID_STAGE_A);
    if (call === 2) return errGeminiRes(503, "Temporary 503");
    return okGeminiRes(VALID_STAGE_B);
  };

  const res = await reviewShadowObservationWithGemini(SAMPLE_OBS, "user1", {
    env: makeEnv(),
    fetchImpl,
    sleepImpl: async () => {},
  });

  assert.equal(call, 3);
  assert.equal(res.ok, true);
  assert.equal(res.stage_b_status, "COMPLETED");
  assert.equal(res.review.model_comparison.outcome, "AGREEMENT");
});

test("Phase 8.11 (B3): Stage B-only retry skips Stage A completely and reuses existingStageA", async () => {
  const { reviewShadowObservationWithGemini, __resetShadowReviewerStateForTests } = loadShadowReviewer();
  __resetShadowReviewerStateForTests();

  let call = 0;
  const fetchImpl = async () => {
    call += 1;
    return okGeminiRes(VALID_STAGE_B);
  };

  const res = await reviewShadowObservationWithGemini(SAMPLE_OBS, "user1", {
    env: makeEnv(),
    fetchImpl,
    sleepImpl: async () => {},
    stageBOnly: true,
    existingStageA: JSON.parse(VALID_STAGE_A),
  });

  assert.equal(call, 1); // Only Stage B called!
  assert.equal(res.ok, true);
  assert.equal(res.stage_b_status, "COMPLETED");
  assert.equal(res.diagnostics.stage_a_validation, "reused");
});

test("Phase 8.11 (B4): HTTP 429 respects Retry-After; 401 & 404 do not retry; invalid JSON fails cleanly", async () => {
  const { reviewShadowObservationWithGemini, __resetShadowReviewerStateForTests } = loadShadowReviewer();

  // 429 with Retry-After: 2 -> retries with 2000ms sleep
  __resetShadowReviewerStateForTests();
  const sleeps = [];
  let c429 = 0;
  const res429 = await reviewShadowObservationWithGemini(SAMPLE_OBS, "user1", {
    env: makeEnv(),
    fetchImpl: async () => {
      c429 += 1;
      if (c429 === 1) return okGeminiRes(VALID_STAGE_A);
      if (c429 === 2) return errGeminiRes(429, "rate limit", { "retry-after": "2" });
      return okGeminiRes(VALID_STAGE_B);
    },
    sleepImpl: async (ms) => { sleeps.push(ms); },
  });
  assert.equal(res429.ok, true);
  assert.equal(sleeps[0], 2000);

  // 401 does NOT retry
  __resetShadowReviewerStateForTests();
  let c401 = 0;
  const res401 = await reviewShadowObservationWithGemini(SAMPLE_OBS, "user1", {
    env: makeEnv(),
    fetchImpl: async () => {
      c401 += 1;
      return errGeminiRes(401, "invalid key");
    },
    sleepImpl: async () => {},
  });
  assert.equal(c401, 1);
  assert.equal(res401.error_code, "GEMINI_INVALID_API_KEY");

  // 404 model unavailable does NOT retry
  __resetShadowReviewerStateForTests();
  let c404 = 0;
  const res404 = await reviewShadowObservationWithGemini(SAMPLE_OBS, "user1", {
    env: makeEnv(),
    fetchImpl: async () => {
      c404 += 1;
      return errGeminiRes(404, "not found");
    },
    sleepImpl: async () => {},
  });
  assert.equal(c404, 1);
  assert.equal(res404.error_code, "GEMINI_MODEL_UNAVAILABLE");

  // Invalid JSON in Stage B preserves Stage A and marks PERMANENT_FAILURE
  __resetShadowReviewerStateForTests();
  let cBadJson = 0;
  const resBadJson = await reviewShadowObservationWithGemini(SAMPLE_OBS, "user1", {
    env: makeEnv(),
    fetchImpl: async () => {
      cBadJson += 1;
      if (cBadJson === 1) return okGeminiRes(VALID_STAGE_A);
      return okGeminiRes("{bad json");
    },
    sleepImpl: async () => {},
  });
  assert.equal(resBadJson.review_status, "partial");
  assert.equal(resBadJson.stage_b_status, "PERMANENT_FAILURE");
  assert.equal(resBadJson.error_code, "GEMINI_INVALID_RESPONSE");
  assert.equal(resBadJson.review.model_comparison, null);
});
