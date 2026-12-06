import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  __resetShadowReviewerStateForTests,
  reviewShadowObservationWithGemini,
} from "../supabase/functions/_shared/shadowAiReviewer.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function makeEnv(overrides = {}) {
  const map = {
    GEMINI_API_KEY: "AIzaFakeTestKey12345678901234567890",
    GEMINI_MODEL: "gemini-3.1-flash-lite",
    AI_RATE_LIMIT_PER_MIN: "10",
    AI_TIMEOUT_MS: "2000",
    ...overrides,
  };
  return { get: (k) => map[k] };
}

function makeObs(overrides = {}) {
  return {
    observation_id: "obs-73-1",
    privacy_safe_url: "https://example.com/login",
    registrable_domain: "example.com",
    production_verdict: "SAFE",
    production_score: 0,
    deterministic_rule_ids: [],
    reputation_output: { status: "clean" },
    url_model_output: { status: "executed", predicted_label: "benign", calibrated_probability: 0.03 },
    website_v1_1_output: { status: "executed", predicted_label: "benign", calibrated_probability: 0.04 },
    website_v1_2_output: { status: "executed", predicted_label: "benign", calibrated_probability: 0.02 },
    disagreement_category: "agreement",
    inspection_completeness: "complete",
    page_extraction_status: "ok",
    html_dom_extraction_status: "ok",
    redirect_count: 0,
    ...overrides,
  };
}

test("7.3-1 Valid Stage A & Stage B execution returns completed status and diagnostics", async () => {
  __resetShadowReviewerStateForTests();
  let n = 0;
  const res = await reviewShadowObservationWithGemini(makeObs(), "user-73", {
    env: makeEnv(),
    fetchImpl: async () => {
      n += 1;
      const body =
        n === 1
          ? {
              category: "LIKELY_LEGITIMATE",
              summary: "Clean evidence.",
              supporting_evidence: ["No credential traps"],
              contradicting_evidence: [],
              missing_evidence: [],
              limitations: [],
              certainty: "HIGH",
            }
          : {
              outcome: "AGREEMENT",
              explanation: "Matches benign shadow prediction.",
              potential_error_type: "NONE",
              possible_model_weaknesses: [],
              recommended_follow_up: [],
            };
      return new Response(
        JSON.stringify({ candidates: [{ finishReason: "STOP", content: { parts: [{ text: JSON.stringify(body) }] } }] }),
        { status: 200 },
      );
    },
  });
  assert.equal(res.ok, true);
  assert.equal(res.review_status, "completed");
  assert.equal(res.stage_a_ok, true);
  assert.equal(res.stage_b_ok, true);
  assert.equal(res.diagnostics.stage_a_status, "ok");
  assert.equal(res.diagnostics.stage_b_status, "ok");
  assert.equal(res.diagnostics.stage_a_finish_reason, "STOP");
});

test("7.3-2 Stage A failure never fabricates Stage B; Stage B failure preserves Stage A as partial", async () => {
  __resetShadowReviewerStateForTests();
  const stageAFail = await reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-a-fail" }), "user-a", {
    env: makeEnv(),
    fetchImpl: async () => new Response("Invalid key", { status: 401 }),
  });
  assert.equal(stageAFail.ok, false);
  assert.equal(stageAFail.review_status, "failed");
  assert.equal(stageAFail.stage_a_ok, false);
  assert.equal(stageAFail.stage_b_ok, false);
  assert.equal(stageAFail.review, null);
  assert.equal(stageAFail.error_code, "GEMINI_INVALID_API_KEY");
  assert.equal(stageAFail.diagnostics.stage_b_status, "skipped");

  __resetShadowReviewerStateForTests();
  let call = 0;
  const stageBFail = await reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-b-fail" }), "user-b", {
    env: makeEnv(),
    fetchImpl: async () => {
      call += 1;
      if (call === 1) {
        return new Response(
          JSON.stringify({
            candidates: [
              {
                finishReason: "STOP",
                content: {
                  parts: [
                    {
                      text: JSON.stringify({
                        category: "LIKELY_LEGITIMATE",
                        summary: "Stage A OK",
                        supporting_evidence: [],
                        contradicting_evidence: [],
                        missing_evidence: [],
                        limitations: [],
                        certainty: "MEDIUM",
                      }),
                    },
                  ],
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ candidates: [{ finishReason: "SAFETY" }] }), { status: 200 });
    },
  });
  assert.equal(stageBFail.ok, false);
  assert.equal(stageBFail.review_status, "partial");
  assert.equal(stageBFail.stage_a_ok, true);
  assert.equal(stageBFail.stage_b_ok, false);
  assert.equal(stageBFail.error_code, "GEMINI_SAFETY_BLOCKED");
  assert.equal(stageBFail.review.model_comparison, null);
  assert.equal(stageBFail.review.independent_assessment.category, "LIKELY_LEGITIMATE");
});

test("7.3-3 Safety-blocked, empty response, malformed JSON, schema failure, and duplicate concurrent requests", async () => {
  // Safety-blocked
  __resetShadowReviewerStateForTests();
  const safetyRes = await reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-safety" }), "u1", {
    env: makeEnv(),
    fetchImpl: async () =>
      new Response(JSON.stringify({ promptFeedback: { blockReason: "SAFETY" } }), { status: 200 }),
  });
  assert.equal(safetyRes.error_code, "GEMINI_SAFETY_BLOCKED");
  assert.equal(safetyRes.review, null);

  // Empty response
  __resetShadowReviewerStateForTests();
  const emptyRes = await reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-empty" }), "u2", {
    env: makeEnv(),
    fetchImpl: async () =>
      new Response(JSON.stringify({ candidates: [{ finishReason: "STOP", content: { parts: [{ text: "" }] } }] }), {
        status: 200,
      }),
  });
  assert.equal(emptyRes.error_code, "GEMINI_EMPTY_RESPONSE");

  // Malformed JSON
  __resetShadowReviewerStateForTests();
  const jsonRes = await reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-json" }), "u3", {
    env: makeEnv(),
    fetchImpl: async () =>
      new Response(JSON.stringify({ candidates: [{ finishReason: "STOP", content: { parts: [{ text: "{bad" }] } }] }), {
        status: 200,
      }),
  });
  assert.equal(jsonRes.error_code, "GEMINI_INVALID_JSON");

  // Schema failure
  __resetShadowReviewerStateForTests();
  const schemaRes = await reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-schema" }), "u4", {
    env: makeEnv(),
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          candidates: [
            { finishReason: "STOP", content: { parts: [{ text: JSON.stringify({ category: "WRONG", summary: "x" }) }] } },
          ],
        }),
        { status: 200 },
      ),
  });
  assert.equal(schemaRes.error_code, "GEMINI_SCHEMA_VALIDATION_FAILED");

  // Duplicate concurrent requests share 1 Stage A + 1 Stage B call
  __resetShadowReviewerStateForTests();
  let upstreamCount = 0;
  const dupFetch = async () => {
    upstreamCount += 1;
    await new Promise((r) => setTimeout(r, 20));
    const payload =
      upstreamCount === 1
        ? {
            category: "LIKELY_LEGITIMATE",
            summary: "OK",
            supporting_evidence: [],
            contradicting_evidence: [],
            missing_evidence: [],
            limitations: [],
            certainty: "HIGH",
          }
        : {
            outcome: "AGREEMENT",
            explanation: "Match",
            potential_error_type: "NONE",
            possible_model_weaknesses: [],
            recommended_follow_up: [],
          };
    return new Response(
      JSON.stringify({ candidates: [{ finishReason: "STOP", content: { parts: [{ text: JSON.stringify(payload) }] } }] }),
      { status: 200 },
    );
  };
  const [r1, r2] = await Promise.all([
    reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-dup" }), "u5", { env: makeEnv(), fetchImpl: dupFetch }),
    reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-dup" }), "u6", { env: makeEnv(), fetchImpl: dupFetch }),
  ]);
  assert.equal(upstreamCount, 2);
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(r2.deduplicated, true);
});

test("7.3-4 Edge Function auth, ownership, DB error surface, and Frontend error parsing", () => {
  const edgeSrc = fs.readFileSync(path.join(ROOT, "supabase", "functions", "generate-insights", "index.ts"), "utf8");
  assert.ok(edgeSrc.includes("AUTH_REQUIRED"));
  assert.ok(edgeSrc.includes("OBSERVATION_NOT_FOUND"));
  assert.ok(edgeSrc.includes("OBSERVATION_ACCESS_DENIED"));
  assert.ok(edgeSrc.includes("DATABASE_INSERT_FAILED"));
  assert.ok(edgeSrc.includes("db_saved"));

  const panelSrc = fs.readFileSync(path.join(ROOT, "dashboard", "src", "components", "ShadowAiReviewPanel.tsx"), "utf8");
  assert.ok(panelSrc.includes("error.context.json()"));
  assert.ok(panelSrc.includes("TWO_STAGE_REVIEW_TIMEOUT_MS = 45000"));
  assert.ok(panelSrc.includes("Partial (Stage A Only)"));

  const supaSrc = fs.readFileSync(path.join(ROOT, "dashboard", "src", "lib", "supabase.ts"), "utf8");
  assert.ok(supaSrc.includes("EDGE_FUNCTION_TIMEOUT_MS = 45000"));
});

test("7.3-5 Live Gemini API end-to-end check (runs only when GEMINI_API_KEY is set locally)", async (t) => {
  const liveKey = (process.env.GEMINI_API_KEY || process.env.AI_API_KEY || "").trim();
  if (!liveKey) {
    t.skip("GEMINI_API_KEY is not set locally; skipping live API call without fabricating responses.");
    return;
  }
  __resetShadowReviewerStateForTests();
  const res = await reviewShadowObservationWithGemini(makeObs({ observation_id: "obs-73-live" }), "live-user");
  assert.equal(res.ok, true, `Live Gemini call failed: ${res.error_code} ${res.error_message}`);
  assert.equal(res.stage_a_ok, true);
  assert.equal(res.stage_b_ok, true);
});
