import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

import {
  analyzeTextAndEmailIntelligence,
  analyzeUrlIntelligence,
  calculateDeterministicScore,
} from "../supabase/functions/_shared/detectionEngine.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);
const rules = require("../extension/rules.js");

const dataset = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "phase7_5_frr_dataset.json"), "utf8"));

function wilsonCI(k, n) {
  if (n === 0) return [0, 0];
  const z = 1.96;
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const m = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * n)) / n)) / d;
  return [+(Math.max(0, c - m) * 100).toFixed(2), +(Math.min(1, c + m) * 100).toFixed(2)];
}

function computeStats(tp, fp, tn, fn) {
  const neg = fp + tn;
  const pos = tp + fn;
  return {
    tp,
    fp,
    tn,
    fn,
    fpr: +((fp / neg) * 100).toFixed(2),
    fpr_ci95: wilsonCI(fp, neg),
    fnr: +((fn / pos) * 100).toFixed(2),
    fnr_ci95: wilsonCI(fn, pos),
    frr: +((fp / neg) * 100).toFixed(2),
    precision: +((tp / (tp + fp || 1)) * 100).toFixed(2),
    recall: +((tp / (pos || 1)) * 100).toFixed(2),
    specificity: +((tn / (neg || 1)) * 100).toFixed(2),
  };
}

test("7.5-1 Website modality: 0% FRR on 15 legitimate hard-negatives and 100% recall on 8 malicious controls", () => {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const s of dataset.website.legitimate) {
    const ext = rules.calculateRisk(rules.analyzeUrl(s.url));
    const ts = analyzeUrlIntelligence(s.url);
    assert.equal(ts.isOfficial, true, `Backend should recognize ${s.url} as official`);
    if (ext.risk_score >= 40) fp += 1;
    else tn += 1;
  }
  for (const s of dataset.website.malicious) {
    const ext = rules.calculateRisk(rules.analyzeUrl(s.url));
    const ts = analyzeUrlIntelligence(s.url);
    assert.equal(ts.isOfficial, false, `Backend must NOT mark malicious ${s.url} as official`);
    if (ext.risk_score >= 40) tp += 1;
    else fn += 1;
  }
  const stats = computeStats(tp, fp, tn, fn);
  assert.equal(stats.fp, 0, `Website FPs should be 0 (got ${JSON.stringify(stats)})`);
  assert.equal(stats.fn, 0, `Website FNs should be 0 (got ${JSON.stringify(stats)})`);
});

test("7.5-2 Email modality: 0% FRR on 6 legitimate official alerts and 100% recall on 4 malicious controls", () => {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const s of dataset.email.legitimate) {
    const ext = rules.calculateRisk(rules.analyzeEmail(s.sender, s.subject, s.body));
    const ts = analyzeTextAndEmailIntelligence(s.body, s.sender, s.subject);
    const tsScore = calculateDeterministicScore(ts.indicators).score;
    assert.ok(tsScore < 40, `Backend email score for ${s.id} should be < 40 (got ${tsScore})`);
    if (ext.risk_score >= 40) fp += 1;
    else tn += 1;
  }
  for (const s of dataset.email.malicious) {
    const ext = rules.calculateRisk(rules.analyzeEmail(s.sender, s.subject, s.body));
    if (ext.risk_score >= 40) tp += 1;
    else fn += 1;
  }
  const stats = computeStats(tp, fp, tn, fn);
  assert.equal(stats.fp, 0, `Email FPs should be 0 (got ${JSON.stringify(stats)})`);
  assert.equal(stats.fn, 0, `Email FNs should be 0 (got ${JSON.stringify(stats)})`);
});

test("7.5-3 Message modality: 0% FRR on 6 legitimate OTP/delivery/bank SMS and 100% recall on 5 malicious controls", () => {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const s of dataset.message.legitimate) {
    const ext = rules.calculateRisk(rules.analyzeText(s.text));
    const ts = analyzeTextAndEmailIntelligence(s.text);
    const tsScore = calculateDeterministicScore(ts.indicators).score;
    assert.ok(tsScore < 40, `Backend message score for ${s.id} should be < 40 (got ${tsScore})`);
    if (ext.risk_score >= 40) fp += 1;
    else tn += 1;
  }
  for (const s of dataset.message.malicious) {
    const ext = rules.calculateRisk(rules.analyzeText(s.text));
    if (ext.risk_score >= 40) tp += 1;
    else fn += 1;
  }
  const stats = computeStats(tp, fp, tn, fn);
  assert.equal(stats.fp, 0, `Message FPs should be 0 (got ${JSON.stringify(stats)})`);
  assert.equal(stats.fn, 0, `Message FNs should be 0 (got ${JSON.stringify(stats)})`);
});

test("7.5-4 Payment & OCR modality: 0% FRR on 4 legitimate payment/QR/receipts and 100% recall on 4 malicious controls", () => {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const s of dataset.payment.legitimate) {
    const ext = rules.scanPayment(s.input, s.type);
    assert.equal(ext.payment_status, "unverified");
    if (ext.risk_score >= 40) fp += 1;
    else tn += 1;
  }
  for (const s of dataset.payment.malicious) {
    const ext = rules.scanPayment(s.input, s.type);
    if (ext.risk_score >= 40) tp += 1;
    else fn += 1;
  }
  const stats = computeStats(tp, fp, tn, fn);
  assert.equal(stats.fp, 0, `Payment FPs should be 0 (got ${JSON.stringify(stats)})`);
  assert.equal(stats.fn, 0, `Payment FNs should be 0 (got ${JSON.stringify(stats)})`);
});
