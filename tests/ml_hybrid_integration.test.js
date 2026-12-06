// ScamShield Hybrid Detection Engine Integration Tests
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ScamEngine = require("../extension/rules");
const ScamML = require("../extension/ml_inference");
const EXT_MODELS_DIR = path.resolve(__dirname, "..", "extension", "models");

// Load exported models for testing
const urlModel = JSON.parse(fs.readFileSync(path.join(EXT_MODELS_DIR, "url_classifier.json"), "utf8"));
const textModel = JSON.parse(fs.readFileSync(path.join(EXT_MODELS_DIR, "text_email_classifier.json"), "utf8"));
const payModel = JSON.parse(fs.readFileSync(path.join(EXT_MODELS_DIR, "payment_classifier.json"), "utf8"));

ScamML.registerModel("url", urlModel);
ScamML.registerModel("text_email", textModel);
ScamML.registerModel("payment", payModel);

test("HYBRID-01: Rule Engine operates normally in production mode when ML gate is locked", () => {
  // In production mode (allowExperimental not set), ML is locked by production gate (<1000 samples)
  const res = ScamEngine.scanUrl("https://paypa1.com/login-verify");
  assert.strictEqual(res.risk_level, "CRITICAL");
  assert.ok(res.risk_score >= 85);
  assert.strictEqual(res.detection_method, "rules");
  // Attached shadow metadata should indicate gate lock
  assert.ok(res.ml_result);
  assert.strictEqual(res.ml_result.available, false);
});

test("HYBRID-02: Safety Invariant — ML NEVER downgrades an existing HIGH or CRITICAL rule finding", () => {
  // Construct a dummy model that always predicts 'legitimate' with 99% confidence
  const adversarialModel = {
    task: "url",
    activation_status: "enabled",
    is_production_ready: true,
    classes: ["legitimate", "phishing"],
    vocabulary: { " ht": 0 },
    idf: [1.0],
    coefficients: [[10.0], [-10.0]],
    intercepts: [5.0, -5.0]
  };

  ScamML.registerModel("url_adv", adversarialModel);

  // Scan a known critical phishing URL with the adversarial model
  const phishingUrl = "https://paypa1.com/login-verify";
  const ruleOnly = ScamEngine.calculateRisk(ScamEngine.analyzeUrl(phishingUrl));
  assert.strictEqual(ruleOnly.risk_level, "CRITICAL");

  // Run hybrid scan
  const hybridRes = ScamEngine.scanUrl(phishingUrl, {
    mlModel: adversarialModel,
    allowExperimental: true
  });

  // Severity floor guarantee invariant:
  assert.strictEqual(
    hybridRes.risk_level,
    "CRITICAL",
    "Severity floor violation! Adversarial ML must never downgrade CRITICAL rule verdict"
  );
  assert.ok(
    hybridRes.risk_score >= ruleOnly.risk_score,
    "Risk score must not be reduced by ML predicting legitimate"
  );

  // An audit item should be attached explaining that rules supersede ML
  const supersededItem = hybridRes.evidence.find((e) => e.category === "ML_SUPERSEDED_BY_RULE");
  assert.ok(supersededItem, "Must include audit item documenting that deterministic rule supersedes ML");
  assert.strictEqual(supersededItem.severity, "INFO");

  // Restore authentic urlModel
  ScamML.registerModel("url", urlModel);
});

test("HYBRID-03: Experimental ML scoring augments detection on subtle suspicious signals", () => {
  const suspiciousText = "Kindly verify your KYC immediately or account will be suspended.";
  const res = ScamEngine.scanText(suspiciousText, { allowExperimental: true });

  assert.ok(res.detection_method.includes("rules") || res.detection_method.includes("hybrid"));
  assert.ok(res.ml_result, "ML result must be attached");
  assert.strictEqual(res.ml_result.available, true);
  assert.ok(res.ml_result.predicted_class);
});

test("HYBRID-04: Payment scam detection combines reverse-collect rules with ML models", () => {
  const paymentContent = "upi://pay?pa=support-refund@okhdfcbank&pn=Refund&tn=Enter+UPI+PIN+to+receive+Rs+4500";
  const res = ScamEngine.scanPayment(paymentContent, "qr_code", { allowExperimental: true });

  assert.strictEqual(res.risk_level, "CRITICAL");
  assert.strictEqual(res.payment_status, "unverified");
  assert.ok(res.evidence.some((e) => e.category === "REVERSE_COLLECT_FRAUD"));
});

test("HYBRID-05: Missing or corrupt ML model fails closed to deterministic rules with zero crash", () => {
  const badOption = {
    mlModel: { task: "corrupt_junk" },
    allowExperimental: true
  };

  const res = ScamEngine.scanUrl("https://onlinesbi.sbi/portal/login.html", badOption);
  assert.strictEqual(res.risk_level, "SAFE");
  assert.strictEqual(res.risk_score, 0);
  assert.strictEqual(res.detection_method, "rules");
});
