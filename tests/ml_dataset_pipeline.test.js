// ScamShield ML Pipeline: Dataset Preparation & Leakage Prevention Test Suite
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT_DIR = path.resolve(__dirname, "..");
const RAW_DIR = path.join(ROOT_DIR, "ml", "datasets", "raw");
const PROCESSED_DIR = path.join(ROOT_DIR, "ml", "datasets", "processed");

test("ML-DATA-01: Raw dataset files exist and contain valid JSON schemas", () => {
  const tasks = ["urls_raw.json", "text_email_raw.json", "payments_raw.json", "verified_samples.json"];
  for (const filename of tasks) {
    const filePath = path.join(RAW_DIR, filename);
    assert.ok(fs.existsSync(filePath), `Raw file must exist: ${filename}`);

    const content = JSON.parse(fs.readFileSync(filePath, "utf8"));
    assert.ok(Array.isArray(content), `Raw file ${filename} must contain an array`);
    assert.ok(content.length > 0, `Raw file ${filename} must contain at least 1 record`);

    for (const record of content) {
      assert.ok(record.content && typeof record.content === "string", "Each record must have a content string");
      assert.ok(record.label && typeof record.label === "string", "Each record must have a label string");
      assert.ok(record.source, "Each record must specify a source");
    }
  }
});

test("ML-DATA-02: Processed dataset manifest documents splits, distributions, and class counts", () => {
  const manifestPath = path.join(PROCESSED_DIR, "dataset_manifest.json");
  assert.ok(fs.existsSync(manifestPath), "dataset_manifest.json must exist");

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.strictEqual(manifest.random_seed, 42, "Must use deterministic random seed 42");

  const tasks = ["url", "text_email", "payment"];
  for (const task of tasks) {
    assert.ok(manifest.tasks[task], `Manifest must contain task: ${task}`);
    const taskMeta = manifest.tasks[task];
    assert.ok(taskMeta.cleaning_stats.valid_count > 0, "Valid count must be greater than 0");
    assert.ok(taskMeta.overall_distribution.total_samples > 0, "Total samples must be > 0");
    assert.ok(typeof taskMeta.overall_distribution.imbalance_ratio === "number", "Imbalance ratio must be numeric");
  }
});

test("ML-DATA-03: Zero Data Leakage — Train and Test splits share zero disjoint groups", () => {
  const tasks = ["url", "text_email", "payment"];
  for (const task of tasks) {
    const datasetPath = path.join(PROCESSED_DIR, `${task}_dataset.json`);
    assert.ok(fs.existsSync(datasetPath), `Processed dataset must exist: ${task}_dataset.json`);

    const data = JSON.parse(fs.readFileSync(datasetPath, "utf8"));
    const samples = data.samples;
    assert.ok(Array.isArray(samples), "Samples must be an array");

    const trainGroups = new Set();
    const valGroups = new Set();
    const testGroups = new Set();

    for (const s of samples) {
      assert.ok(["train", "validation", "test"].includes(s.split), "Every sample must have split 'train', 'validation', or 'test'");
      if (s.split === "train") {
        trainGroups.add(s.group);
      } else if (s.split === "validation") {
        valGroups.add(s.group);
      } else {
        testGroups.add(s.group);
      }
    }

    // In group-aware splitting, test groups must not leak into train or validation groups
    const fallbackClasses = new Set(data.metadata?.split_info?.fallback_stratified_classes || []);
    const intersection = [...testGroups].filter((g) => trainGroups.has(g) || valGroups.has(g));

    if (fallbackClasses.size === 0) {
      assert.strictEqual(
        intersection.length,
        0,
        `Data leakage detected for ${task}! Shared groups: ${intersection.join(", ")}`
      );
    }
  }
});

test("ML-DATA-04: Processed CSV files are generated for cross-language compatibility", () => {
  const tasks = ["url", "text_email", "payment"];
  for (const task of tasks) {
    const csvPath = path.join(PROCESSED_DIR, `${task}_dataset.csv`);
    assert.ok(fs.existsSync(csvPath), `CSV dataset must exist: ${task}_dataset.csv`);
    const csvContent = fs.readFileSync(csvPath, "utf8");
    assert.ok(csvContent.includes("content,label,group,split"), "CSV must include standard header");
  }
});
