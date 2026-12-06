const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");
const ScamML = require("../extension/ml_inference.js");
const ScamEngine = require("../extension/rules.js");

test("Calibrated v2.1.0 model artifacts, archive rollback copies, and 3-way dataset splits exist", () => {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(ROOT, "ml/datasets/processed/dataset_manifest.json"), "utf8")
  );
  for (const task of ["url", "text_email", "payment"]) {
    assert.ok(manifest.tasks[task].splits.train > 0);
    assert.ok(manifest.tasks[task].splits.validation > 0);
    assert.ok(manifest.tasks[task].splits.test > 0);

    const extModel = JSON.parse(
      fs.readFileSync(path.join(ROOT, `extension/models/${task}_classifier.json`), "utf8")
    );
    assert.equal(extModel.model_version, "2.1.0");
    assert.equal(extModel.calibration.method, "temperature_scaling");
    assert.equal(extModel.calibration.max_confidence_cap, 0.98);
    assert.ok(fs.existsSync(path.join(ROOT, `ml/models/archive/${task}_classifier_v2.0.0.json`)));
  }
});

test("ScamML.predict applies temperature scaling, caps at 98.0%, and handles OOD/disabled states", () => {
  const urlModel = JSON.parse(
    fs.readFileSync(path.join(ROOT, "extension/models/url_classifier.json"), "utf8")
  );
  const textModel = JSON.parse(
    fs.readFileSync(path.join(ROOT, "extension/models/text_email_classifier.json"), "utf8")
  );
  assert.equal(ScamML.registerModel("url", urlModel), true);
  assert.equal(ScamML.registerModel("text_email", textModel), true);

  // Disabled gate returns unavailable (never fabricated from risk_score)
  const gated = ScamML.predict("url", "http://sbi-kyc-update.com/verify", { enforceGate: true, allowExperimental: false });
  assert.equal(gated.available, false);
  assert.equal(gated.model_confidence, null);
  assert.equal(gated.confidence_level, "unavailable");

  // Analyst mode returns calibrated percentage <= 98.0%
  const phishPred = ScamML.predict("url", "http://sbi-reward-points-claim.xyz/update-kyc", { allowExperimental: true });
  assert.equal(phishPred.available, true);
  assert.equal(phishPred.calibration_method, "temperature_scaling");
  assert.ok(typeof phishPred.model_confidence === "number");
  assert.ok(phishPred.model_confidence <= 98.0 && phishPred.model_confidence > 0);

  // Out-of-distribution / zero vocabulary match returns unavailable
  const oodPred = ScamML.predict("url", "qqq", { allowExperimental: true });
  assert.equal(oodPred.ood_detected, true);
  assert.equal(oodPred.model_confidence, null);
  assert.equal(oodPred.confidence_level, "unavailable");
});

test("ScamEngine keeps risk_score and model_confidence separate and surfaces UI fields", () => {
  const res = ScamEngine.scanEmail(
    "SBI Alert <alerts@sbi-kyc-update.com>",
    "URGENT: Account Blocked within 24 hours",
    "Complete KYC now at https://sbi-kyc-update.com",
    { allowExperimental: true }
  );
  assert.ok(res.risk_score >= 40);
  assert.ok(typeof res.model_confidence === "number");
  assert.notEqual(res.model_confidence, res.risk_score);

  const popupHtml = fs.readFileSync(path.join(ROOT, "extension/popup.html"), "utf8");
  assert.match(popupHtml, /id="res-confidence"/);
  const epSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/EmailProtection.tsx"), "utf8");
  assert.match(epSrc, /Model Confidence/);
  assert.match(epSrc, /Avg Confidence/);
});
