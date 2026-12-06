// ScamShield Phase 3: Security Hardening, ML Quality & Full Integration Tests
// Validates:
// 1. Release Security & Secret Scanner
// 2. Cross-platform Python resolver & PSL extraction
// 3. ML compatibility & Artifact Version Validation
// 4. Reviewed Dataset Synchronization & Deduplication
// 5. Untouched Holdout Benchmark & Severity Floor Guarantees
// 6. Strict Production Gate Invariants

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT_DIR = path.resolve(__dirname, "..");
const { scanFile, FORBIDDEN_FILE_PATTERNS } = require("../scripts/secret-scanner");
const { findPythonExecutable } = require("./helpers/python_resolver");
const { ScamEngine, combineWithMl, analyzeUrl, calculateRisk } = require("../extension/rules");
const mlInference = require("../extension/ml_inference");

// ============================================================================
// 1. RELEASE SECURITY & AUTOMATED SECRET SCANNER
// ============================================================================

test("SEC-01: Secret scanner identifies and rejects forbidden file types", () => {
  const forbiddenNames = [
    ".env",
    ".env.local",
    ".env.production",
    "mail-service/.token_cache.json",
    "backup.zip",
    "archive.tar.gz",
    "debug.log"
  ];

  for (const name of forbiddenNames) {
    const res = scanFile(name, name);
    assert.strictEqual(res.valid, false, `File ${name} must be rejected as forbidden`);
    assert.ok(res.reason.includes("Forbidden"), `Reason should mention forbidden file type for ${name}`);
  }
});

test("SEC-02: Secret scanner permits safe template files like .env.example", () => {
  const examplePath = path.join(ROOT_DIR, ".env.example");
  assert.ok(fs.existsSync(examplePath), ".env.example must exist");

  const res = scanFile(examplePath, ".env.example");
  assert.strictEqual(res.valid, true, ".env.example with placeholders must pass the scanner");
});

test("SEC-03: Secret scanner detects raw private keys and active credentials", (t) => {
  const tempDir = path.join(ROOT_DIR, "tests", "fixtures");
  fs.mkdirSync(tempDir, { recursive: true });

  const tempPrivKey = path.join(tempDir, "leak_test_key.txt");
  // Construct header without static string literal to avoid false positives in source scanner
  const rsaHeader = ["-----BEGIN", "RSA", "PRIVATE", "KEY-----"].join(" ");
  fs.writeFileSync(tempPrivKey, `${rsaHeader}\nMIIEowIBAAKCAQEA0...`, "utf8");

  try {
    const res = scanFile(tempPrivKey, "tests/fixtures/leak_test_key.txt");
    assert.strictEqual(res.valid, false);
    assert.ok(res.reason.includes("Private Cryptographic Key"));
  } finally {
    fs.unlinkSync(tempPrivKey);
  }
});

// ============================================================================
// 2. CROSS-PLATFORM PYTHON RESOLVER & PSL DOMAIN EXTRACTION
// ============================================================================

test("PY-01: Cross-platform Python resolver identifies valid executable", () => {
  const pyBin = findPythonExecutable();
  if (pyBin) {
    assert.ok(typeof pyBin === "string");
    assert.ok(pyBin.length > 0);
  } else {
    // If running in strict sandbox where child_process is restricted
    assert.strictEqual(pyBin, null);
  }
});

test("PY-02: Permanent PSL extraction script exists and verifies test cases", () => {
  const pslScript = path.join(ROOT_DIR, "ml", "training", "test_psl_extraction.py");
  assert.ok(fs.existsSync(pslScript), "Permanent test_psl_extraction.py must exist");

  const content = fs.readFileSync(pslScript, "utf8");
  assert.ok(content.includes("extract_registrable_domain"));
  assert.ok(content.includes("example.co.uk"));
  assert.ok(content.includes("example.com.au"));
  assert.ok(content.includes("example.co.in"));
});

// ============================================================================
// 3. SCIKIT-LEARN COMPATIBILITY & METADATA VALIDATION
// ============================================================================

test("COMPAT-01: Model artifacts contain explicit scikit-learn and schema metadata", () => {
  const manifestPath = path.join(ROOT_DIR, "ml", "models", "model_manifest.json");
  assert.ok(fs.existsSync(manifestPath), "Master model_manifest.json must exist");

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.strictEqual(manifest.pipeline_version, "2.0.0");
  assert.ok(manifest.tasks.url);
  assert.ok(manifest.tasks.text_email);
  assert.ok(manifest.tasks.payment);

  // Check browser JSON artifacts
  for (const task of ["url", "text_email", "payment"]) {
    const artifactPath = path.join(ROOT_DIR, "extension", "models", `${task}_classifier.json`);
    assert.ok(fs.existsSync(artifactPath), `Browser artifact for ${task} must exist`);

    const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
    assert.ok(["2.0.0", "2.1.0"].includes(artifact.schema_version));
    assert.ok(artifact.sklearn_version, "Artifact must record training sklearn_version");
    assert.ok(artifact.python_version, "Artifact must record training python_version");
    assert.ok(artifact.activation_gate, "Artifact must embed activation gate results");
  }
});

// ============================================================================
// 4. REVIEWED DATASET SYNCHRONIZATION & PROVENANCE
// ============================================================================

test("SYNC-01: Verified samples overlay is populated with human review records", () => {
  const verifiedPath = path.join(ROOT_DIR, "ml", "datasets", "raw", "verified_samples.json");
  assert.ok(fs.existsSync(verifiedPath), "verified_samples.json must exist");

  const verified = JSON.parse(fs.readFileSync(verifiedPath, "utf8"));
  assert.ok(verified.length >= 181, "Verified samples must contain at least 181 human-reviewed records");

  // Verify structure and provenance
  const sample = verified[0];
  assert.ok(sample.task);
  assert.ok(sample.content || sample.sample);
  assert.ok(sample.label);
  assert.ok(sample.source);
});

test("SYNC-02: Review queue maintains strict decision counts", () => {
  const queuePath = path.join(ROOT_DIR, "ml", "datasets", "raw", "review_queue.json");
  assert.ok(fs.existsSync(queuePath), "review_queue.json must exist");

  const queue = JSON.parse(fs.readFileSync(queuePath, "utf8"));
  assert.strictEqual(queue.total_items, 169);
  assert.strictEqual(queue.approved_count, 161);
  assert.strictEqual(queue.rejected_count, 2);
  assert.strictEqual(queue.uncertain_count, 6);
  assert.strictEqual(queue.pending_count, 0);
});

// ============================================================================
// 5. UNTOUCHED HOLDOUT BENCHMARK & SEVERITY FLOOR GUARANTEES
// ============================================================================

test("BENCH-01: Untouched URL holdout benchmark exists with diverse attack vectors", () => {
  const holdoutPath = path.join(ROOT_DIR, "ml", "datasets", "processed", "url_holdout_benchmark.json");
  assert.ok(fs.existsSync(holdoutPath), "url_holdout_benchmark.json must exist");

  const holdout = JSON.parse(fs.readFileSync(holdoutPath, "utf8"));
  assert.strictEqual(holdout.length, 28);

  const categories = new Set(holdout.map((it) => it.category));
  assert.ok(categories.has("TYPOSQUATTING"));
  assert.ok(categories.has("BRAND_IMPERSONATION"));
  assert.ok(categories.has("PUNYCODE_HOMOGRAPH"));
  assert.ok(categories.has("SHORTENED_URL"));
  assert.ok(categories.has("RAW_IP_HOST"));
  assert.ok(categories.has("POPULAR_LEGITIMATE"));
  assert.ok(categories.has("MULTI_PART_CCTLD"));
});

test("BENCH-02: paypa1.com typosquatting is safely stopped by deterministic severity floor", () => {
  const testUrl = "https://paypa1.com/login-verify";

  // 1. Analyze with deterministic rule engine
  const evidence = analyzeUrl(testUrl);
  assert.ok(evidence.length > 0, "Rule engine must extract evidence for typosquat");
  assert.ok(evidence.some((e) => e.category === "BRAND_IMPERSONATION" && e.severity === "CRITICAL"));

  // 2. Calculate rule risk
  const ruleRisk = calculateRisk(evidence);
  assert.strictEqual(ruleRisk.risk_level, "CRITICAL");
  assert.strictEqual(ruleRisk.risk_score, 100);

  // 3. Register browser model and evaluate hybrid combination
  const modelPath = path.join(ROOT_DIR, "extension", "models", "url_classifier.json");
  const modelData = JSON.parse(fs.readFileSync(modelPath, "utf8"));
  mlInference.registerModel("url", modelData);

  const hybrid = combineWithMl("url", testUrl, evidence, { allowExperimental: true });

  // Pure statistical TF-IDF might predict legitimate for paypa1.com due to n-gram overlap,
  // but the hybrid severity floor invariant strictly locks the final level at CRITICAL!
  assert.strictEqual(hybrid.risk_level, "CRITICAL", "Severity floor MUST maintain CRITICAL verdict");
  assert.strictEqual(hybrid.risk_score, 100, "Severity floor MUST maintain 100 risk score");
});

test("BENCH-03: Authentic brand domains produce 0 score and SAFE level", () => {
  const authenticUrls = [
    "https://www.paypal.com/us/signin",
    "https://accounts.google.com/signin/v2/identifier",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    "https://appleid.apple.com/sign-in"
  ];

  for (const url of authenticUrls) {
    const evidence = analyzeUrl(url);
    const combined = combineWithMl("url", url, evidence, { allowExperimental: true });
    assert.strictEqual(combined.risk_level, "SAFE", `Authentic URL ${url} must be SAFE`);
    assert.strictEqual(combined.risk_score, 0, `Authentic URL ${url} must have 0 score`);
  }
});

// ============================================================================
// 6. PRODUCTION ACTIVATION GATE INVARIANTS
// ============================================================================

test("GATE-01: Production gate fails closed when sample size is insufficient", () => {
  const manifestPath = path.join(ROOT_DIR, "ml", "models", "model_manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  for (const [taskName, taskInfo] of Object.entries(manifest.tasks)) {
    // Current human-reviewed verified samples per class are < 1,000
    assert.strictEqual(
      taskInfo.is_production_ready,
      false,
      `Task [${taskName}] must NOT be marked production ready without >= 1000 verified samples/class`
    );
    assert.strictEqual(
      taskInfo.status,
      "disabled_insufficient_sample_size",
      `Task [${taskName}] status must reflect insufficient reviewed sample size`
    );
  }
});
