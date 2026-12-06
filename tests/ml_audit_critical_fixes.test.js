// ScamShield ML Audit & Critical Fixes Integration Test Suite
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ScamEngine = require("../extension/rules");
const ScamML = require("../extension/ml_inference");

const ROOT_DIR = path.resolve(__dirname, "..");
const EXT_MODELS_DIR = path.join(ROOT_DIR, "extension", "models");
const ML_MODELS_DIR = path.join(ROOT_DIR, "ml", "models");
const PROCESSED_DIR = path.join(ROOT_DIR, "ml", "datasets", "processed");
const REPORTS_DIR = path.join(ROOT_DIR, "ml", "reports");
const MODEL_CARD_PATH = path.join(ROOT_DIR, "ml", "MODEL_CARD.md");

// 1. Model Loading in Service-Worker / Offline Contexts
test("AUDIT-01: Service-Worker & Popup Model Loading Contexts — All 3 Models Registered", async () => {
  const urlModelPath = path.join(EXT_MODELS_DIR, "url_classifier.json");
  const textModelPath = path.join(EXT_MODELS_DIR, "text_email_classifier.json");
  const payModelPath = path.join(EXT_MODELS_DIR, "payment_classifier.json");

  assert.ok(fs.existsSync(urlModelPath), "url_classifier.json must exist in extension/models");
  assert.ok(fs.existsSync(textModelPath), "text_email_classifier.json must exist in extension/models");
  assert.ok(fs.existsSync(payModelPath), "payment_classifier.json must exist in extension/models");

  const urlData = JSON.parse(fs.readFileSync(urlModelPath, "utf8"));
  const textData = JSON.parse(fs.readFileSync(textModelPath, "utf8"));
  const payData = JSON.parse(fs.readFileSync(payModelPath, "utf8"));

  assert.strictEqual(ScamML.registerModel("url", urlData), true);
  assert.strictEqual(ScamML.registerModel("text_email", textData), true);
  assert.strictEqual(ScamML.registerModel("payment", payData), true);

  const statuses = ScamML.getAllModelStatuses();
  assert.strictEqual(statuses.url.loaded, true);
  assert.strictEqual(statuses.text_email.loaded, true);
  assert.strictEqual(statuses.payment.loaded, true);

  assert.strictEqual(statuses.url.offline_available, true);
  assert.strictEqual(statuses.text_email.offline_available, true);
  assert.strictEqual(statuses.payment.offline_available, true);

  assert.ok(statuses.url.last_loaded !== null);
  assert.ok(/^2\.\d+\.\d+$/.test(statuses.url.model_version));
});

// 2. Missing & Corrupted Artifact Resilience
test("AUDIT-02: Missing Artifacts Fail Safely Without Breaking Runtime", async () => {
  const missingRes = await ScamML.loadModel("nonexistent", "models/ghost_model.json");
  assert.strictEqual(missingRes, false);

  const pred = ScamML.predict("nonexistent", "sample content");
  assert.strictEqual(pred.available, false);
  assert.ok(pred.reason.includes("not loaded"));

  const status = ScamML.getModelStatus("nonexistent");
  assert.strictEqual(status.loaded, false);
  assert.strictEqual(status.active, false);
  assert.strictEqual(status.status, "unavailable");
});

test("AUDIT-03: Corrupted Artifact Schema & Version Validation", () => {
  // Corrupted coefficients dimension
  const corruptCoeffs = {
    task: "corrupted_coeffs",
    classes: ["legitimate", "phishing"],
    vocabulary: { " ht": 0 },
    idf: [1.0],
    coefficients: [[1.0]], // Only 1 row for 2 classes -> invalid
    intercepts: [0.0, 0.0]
  };
  assert.strictEqual(ScamML.registerModel("corrupt_test", corruptCoeffs), false);

  // Corrupted version format
  const corruptVersion = {
    task: "corrupted_version",
    classes: ["legitimate", "phishing"],
    model_version: "invalid!version#format",
    vocabulary: { " ht": 0 },
    idf: [1.0],
    coefficients: [[1.0], [-1.0]],
    intercepts: [0.0, 0.0]
  };
  assert.strictEqual(ScamML.registerModel("corrupt_ver", corruptVersion), false);
});

// 3. Task-Specific Threat Label Mappings (Payment & Spam Handling)
test("AUDIT-04: Task-Specific Label Mapping — 'fraudulent' Payment Is NEVER Treated as Legitimate", () => {
  // Mock model that predicts 'fraudulent' with 92% confidence
  const mockFraudPaymentModel = {
    task: "payment",
    activation_status: "enabled",
    is_production_ready: true,
    model_version: "2.0.0",
    classes: ["legitimate", "suspicious", "fraudulent"],
    vocabulary: { " up": 0, "ref": 1 },
    idf: [1.2, 1.5],
    coefficients: [
      [-2.0, -2.0],
      [0.0, 0.0],
      [3.0, 3.0]
    ],
    intercepts: [-1.0, 0.0, 2.0]
  };

  ScamML.registerModel("payment", mockFraudPaymentModel);

  const scanRes = ScamEngine.scanPayment("refund-desk@okaxis", "upi_id", {
    allowExperimental: true
  });

  assert.ok(scanRes.risk_score >= 80, `Risk score should be high for fraudulent payment, got ${scanRes.risk_score}`);
  assert.ok(["HIGH", "CRITICAL"].includes(scanRes.risk_level), `Expected HIGH or CRITICAL, got ${scanRes.risk_level}`);
  assert.strictEqual(scanRes.detection_method, "hybrid (rules + ml)");

  const mlEvidence = scanRes.evidence.find((e) => e.category === "ML_CLASSIFICATION_ALERT");
  assert.ok(mlEvidence, "Must include ML_CLASSIFICATION_ALERT evidence");
  assert.ok(mlEvidence.reason.includes("[fraudulent]"));
});

test("AUDIT-05: Task-Specific Label Mapping — 'spam' Text Is Handled as Threat, NOT Legitimate", () => {
  // Mock model that predicts 'spam' with 88% confidence
  const mockSpamModel = {
    task: "text_email",
    activation_status: "enabled",
    is_production_ready: true,
    model_version: "2.0.0",
    classes: ["legitimate", "phishing", "spam", "scam"],
    vocabulary: { " dis": 0, "cou": 1 },
    idf: [1.0, 1.2],
    coefficients: [
      [-1.0, -1.0],
      [0.0, 0.0],
      [3.0, 3.0],
      [0.0, 0.0]
    ],
    intercepts: [-1.0, 0.0, 2.0, -1.0]
  };

  ScamML.registerModel("text_email", mockSpamModel);

  const scanRes = ScamEngine.scanText("Exclusive 70% discount on replica watches!", {
    allowExperimental: true
  });

  assert.notStrictEqual(scanRes.risk_level, "SAFE", "Spam prediction must not be labeled SAFE");
  assert.ok(scanRes.risk_score > 0, "Spam prediction must produce positive risk score");
  assert.strictEqual(scanRes.detection_method, "hybrid (rules + ml)");

  const mlEvidence = scanRes.evidence.find((e) => e.category === "ML_CLASSIFICATION_ALERT");
  assert.ok(mlEvidence, "Must include ML_CLASSIFICATION_ALERT for spam");
  assert.ok(mlEvidence.reason.includes("[spam]"));
});

// 4. Severity Floor Protection Invariant
test("AUDIT-06: Severity Floor Invariant — ML Can NEVER Downgrade a HIGH or CRITICAL Finding", () => {
  // Adversarial model that predicts 'legitimate' with 99% probability on all inputs
  const adversarialModel = {
    task: "url",
    activation_status: "enabled",
    is_production_ready: true,
    model_version: "2.0.0",
    classes: ["legitimate", "phishing"],
    vocabulary: { " ht": 0 },
    idf: [1.0],
    coefficients: [[10.0], [-10.0]],
    intercepts: [10.0, -10.0]
  };

  ScamML.registerModel("url", adversarialModel);

  // Test against a known critical phishing URL
  const phishingUrl = "https://paypa1.com/login-verify";
  const res = ScamEngine.scanUrl(phishingUrl, { allowExperimental: true });

  assert.strictEqual(res.risk_level, "CRITICAL", "Must retain CRITICAL verdict from deterministic rules");
  assert.ok(res.risk_score >= 85, `Must retain high risk score, got ${res.risk_score}`);

  // Evidence must reflect that deterministic rules superseded the ML claim
  const supersededEvidence = res.evidence.find((e) => e.category === "ML_SUPERSEDED_BY_RULE");
  assert.ok(supersededEvidence, "Must include ML_SUPERSEDED_BY_RULE audit note");
});

// 5. Experimental vs Production Gate Behavior
test("AUDIT-07: Experimental vs Production Mode — Production Gate Fails Closed", () => {
  const lockedModel = {
    task: "url",
    activation_status: "disabled_insufficient_sample_size",
    is_production_ready: false,
    model_version: "2.0.0",
    classes: ["legitimate", "phishing"],
    vocabulary: { " ht": 0 },
    idf: [1.0],
    coefficients: [[-2.0], [2.0]],
    intercepts: [-1.0, 1.0]
  };

  ScamML.registerModel("url", lockedModel);

  // In default production mode (allowExperimental not set), ML is locked
  const prodRes = ScamEngine.scanUrl("https://example.com/test");
  assert.strictEqual(prodRes.detection_method, "rules");
  assert.strictEqual(prodRes.ml_result.available, false);

  // In analyst experimental mode, ML runs and attaches shadow diagnostics
  const expRes = ScamEngine.scanUrl("https://example.com/test", { allowExperimental: true });
  assert.strictEqual(expRes.ml_result.available, true);
  assert.ok(expRes.ml_result.probabilities);
});

// 6. Dataset Manifest and Evaluation Consistency
test("AUDIT-08: Dataset Manifest, Model Manifest & Model Card Consistency", () => {
  const datasetManifestPath = path.join(PROCESSED_DIR, "dataset_manifest.json");
  const modelManifestPath = path.join(ML_MODELS_DIR, "model_manifest.json");

  assert.ok(fs.existsSync(datasetManifestPath), "dataset_manifest.json must exist");
  assert.ok(fs.existsSync(modelManifestPath), "model_manifest.json must exist");
  assert.ok(fs.existsSync(MODEL_CARD_PATH), "MODEL_CARD.md must exist");

  const dManifest = JSON.parse(fs.readFileSync(datasetManifestPath, "utf8"));
  const mManifest = JSON.parse(fs.readFileSync(modelManifestPath, "utf8"));
  const modelCard = fs.readFileSync(MODEL_CARD_PATH, "utf8");

  for (const task of ["url", "text_email", "payment"]) {
    const dTask = dManifest.tasks[task];
    const mTask = mManifest.tasks[task];

    assert.ok(dTask, `Dataset manifest must contain task: ${task}`);
    assert.ok(mTask, `Model manifest must contain task: ${task}`);

    // Verify sample counts match exactly
    assert.strictEqual(
      dTask.cleaning_stats.valid_count,
      mTask.total_samples,
      `Total sample count mismatch for ${task}`
    );
    assert.strictEqual(
      dTask.splits.train,
      mTask.train_samples,
      `Train sample count mismatch for ${task}`
    );
    assert.strictEqual(
      dTask.splits.test,
      mTask.test_samples,
      `Test sample count mismatch for ${task}`
    );

    // Verify evaluation report exists and matches
    const evalReportPath = path.join(REPORTS_DIR, `${task}_evaluation.json`);
    assert.ok(fs.existsSync(evalReportPath), `${task}_evaluation.json must exist`);
    const evalReport = JSON.parse(fs.readFileSync(evalReportPath, "utf8"));

    assert.strictEqual(
      evalReport.test_metrics.accuracy,
      mTask.accuracy,
      `Accuracy metric mismatch in ${task}_evaluation.json`
    );
    assert.strictEqual(
      evalReport.test_metrics.macro_f1,
      mTask.macro_f1,
      `Macro F1 metric mismatch in ${task}_evaluation.json`
    );

    // Model card must document task and metrics
    assert.ok(modelCard.includes(task.toUpperCase()), `Model card must mention ${task.toUpperCase()}`);
    assert.ok(modelCard.includes(mTask.accuracy.toString()), `Model card must include accuracy for ${task}`);
  }
});

// 7. Public Suffix List Domain Grouping Verification
test("AUDIT-09: PSL-Aware Registrable Domain Grouping Prevents Multi-Part TLD Leakage", { skip: !require("./helpers/python_resolver").findPythonExecutable() }, () => {
  const { execFileSync } = require("node:child_process");
  const { findPythonExecutable } = require("./helpers/python_resolver");
  const pythonBin = findPythonExecutable();
  if (!pythonBin) {
    // Should not reach here due to { skip } above, but fail closed just in case
    throw new Error("Python executable not found in PATH or environment. Please ensure Python is installed and accessible.");
  }
  const testScript = path.join(ROOT_DIR, "ml", "training", "test_psl_extraction.py");
  const output = execFileSync(pythonBin, [testScript], { encoding: "utf8" });
  assert.ok(output.includes("PSL_VERIFIED"), "Public Suffix List extraction must verify all domains");
});
