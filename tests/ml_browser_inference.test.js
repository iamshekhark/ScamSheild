// ScamShield Offline Machine Learning Browser Inference Test Suite
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ScamML = require("../extension/ml_inference");
const EXT_MODELS_DIR = path.resolve(__dirname, "..", "extension", "models");

test("ML-INF-01: Schema validation rejects malformed or incomplete model artifacts", () => {
  assert.strictEqual(ScamML.validateModelSchema(null), false);
  assert.strictEqual(ScamML.validateModelSchema({}), false);
  assert.strictEqual(ScamML.validateModelSchema({ task: "url" }), false);
  assert.strictEqual(ScamML.validateModelSchema({
    task: "url",
    classes: ["a", "b"],
    vocabulary: {},
    idf: [1, 2],
    coefficients: [[1, 2]], // Needs 2 rows for 2 classes
    intercepts: [0, 0]
  }), false);

  const validModel = {
    task: "test_task",
    classes: ["classA", "classB"],
    vocabulary: { "abc": 0 },
    idf: [1.5],
    coefficients: [[0.5], [-0.5]],
    intercepts: [0.1, -0.1]
  };
  assert.strictEqual(ScamML.validateModelSchema(validModel), true);
});

test("ML-INF-02: Character n-gram extraction (char_wb) correctly extracts padded tokens", () => {
  const ngrams = ScamML.extractCharWbNgrams("hello world", 3, 3);
  // " hello " -> [" he", "hel", "ell", "llo", "lo "]
  assert.ok(ngrams[" he"] > 0, "Should extract prefix space 3-gram");
  assert.ok(ngrams["hel"] > 0, "Should extract interior 3-gram");
  assert.ok(ngrams["lo "] > 0, "Should extract suffix space 3-gram");
  assert.ok(ngrams[" wo"] > 0, "Should extract second word prefix 3-gram");
});

test("ML-INF-03: Production gate locks model inference unless experimental override is set", () => {
  const lockedModel = {
    task: "url",
    activation_status: "disabled_insufficient_sample_size",
    is_production_ready: false,
    classes: ["legitimate", "phishing"],
    vocabulary: { " ht": 0 },
    idf: [1.0],
    coefficients: [[-1.0], [1.0]],
    intercepts: [-0.5, 0.5]
  };

  ScamML.registerModel("test_locked", lockedModel);

  // Standard execution without experimental flag should fail-closed
  const defaultRes = ScamML.predict("test_locked", "https://example.com");
  assert.strictEqual(defaultRes.available, false);
  assert.ok(defaultRes.reason.includes("disabled pending production gate"));

  // Explicit experimental opt-in allowed for testing & audits
  const expRes = ScamML.predict("test_locked", "https://example.com", { allowExperimental: true });
  assert.strictEqual(expRes.available, true);
  assert.ok(expRes.probabilities);
});

test("ML-INF-04: Exported models load cleanly and produce valid probability distributions", () => {
  const tasks = ["url", "text_email", "payment"];
  for (const task of tasks) {
    const modelPath = path.join(EXT_MODELS_DIR, `${task}_classifier.json`);
    assert.ok(fs.existsSync(modelPath), `Exported model must exist: ${task}_classifier.json`);

    const modelData = JSON.parse(fs.readFileSync(modelPath, "utf8"));
    const registered = ScamML.registerModel(task, modelData);
    assert.strictEqual(registered, true, `Model for ${task} must register successfully`);

    const sampleText = task === "url" ? "https://paypa1-security.xyz/login" :
                       task === "payment" ? "upi://pay?pa=scam@ybl&pn=Fake&tn=Enter+PIN+to+receive+cash" :
                       "Urgent: You are under Digital Arrest by police.";

    const res = ScamML.predict(task, sampleText, { allowExperimental: true });
    assert.strictEqual(res.available, true);
    assert.ok(typeof res.predicted_class === "string");
    assert.ok(res.confidence >= 0 && res.confidence <= 1);

    // Verify Softmax sum equals 1.0 (within float precision)
    const probSum = Object.values(res.probabilities).reduce((a, b) => a + b, 0);
    assert.ok(Math.abs(probSum - 1.0) < 0.01, `Probabilities must sum to 1.0, got ${probSum}`);

    // Verify top features explainability
    assert.ok(Array.isArray(res.top_features), "Top features must be an array");
    for (const feat of res.top_features) {
      assert.ok(feat.ngram, "Each top feature must include ngram");
      assert.ok(typeof feat.contribution === "number", "Each top feature must include numeric contribution");
    }
  }
});

test("ML-INF-05: Missing or unregistered models fail gracefully without throwing", () => {
  const res = ScamML.predict("nonexistent_task", "https://example.com");
  assert.strictEqual(res.available, false);
  assert.ok(res.reason.includes("not loaded"));
});
