import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const OVERVIEW_PATH = path.join(ROOT, "dashboard", "src", "components", "Overview.tsx");
const STYLES_PATH = path.join(ROOT, "dashboard", "src", "styles.css");

const UNVERIFIED_IDS = new Set([
  "UNVERIFIED_EVIDENCE_SOURCE",
  "UNVERIFIED_INCOMPLETE",
  "AI_UNAVAILABLE_FALLBACK",
]);

function extractMonitoredThreatSignaturesSim(scans) {
  const safeScans = Array.isArray(scans) ? scans : [];
  const map = new Map();
  for (const s of safeScans) {
    if (!s || !Array.isArray(s.indicators)) continue;
    const scanIsUnverified =
      s.explanation === "UNVERIFIED_INCOMPLETE" || s.explanation === "UNABLE TO INSPECT";
    for (const ind of s.indicators) {
      if (!ind) continue;
      const raw =
        typeof ind.indicator_type === "string" && ind.indicator_type.trim()
          ? ind.indicator_type.trim()
          : typeof ind.description === "string" && ind.description.trim()
            ? ind.description.trim()
            : "";
      if (!raw) continue;
      const isUnverified =
        scanIsUnverified || UNVERIFIED_IDS.has(raw.toUpperCase()) || /^UNVERIFIED_/i.test(raw);
      const kind = isUnverified ? "unverified_or_incomplete" : "observed_threat";
      const existing = map.get(raw);
      if (existing) {
        existing.count += 1;
        if (kind === "observed_threat" && existing.kind === "unverified_or_incomplete") {
          existing.kind = "observed_threat";
        }
      } else {
        map.set(raw, { id: raw, kind, count: 1 });
      }
    }
  }
  const all = Array.from(map.values());
  return {
    hasScans: safeScans.length > 0,
    observedThreatSignatures: all.filter((i) => i.kind === "observed_threat"),
    unverifiedSignatures: all.filter((i) => i.kind === "unverified_or_incomplete"),
  };
}

test("Monitored Signatures (1): Multiple, single, duplicate, and null/undefined indicators", () => {
  const multi = extractMonitoredThreatSignaturesSim([
    {
      explanation: "HIGH RISK",
      indicators: [
        { indicator_type: "KYC_ACCOUNT_BLOCK_PHISHING" },
        { indicator_type: "MALFORMED_URL" },
        { indicator_type: "KYC_ACCOUNT_BLOCK_PHISHING" },
        null,
        { indicator_type: "   " },
        { indicator_type: undefined, description: "" },
      ],
    },
    {
      explanation: "SUSPICIOUS",
      indicators: [{ indicator_type: "BRAND_LOOKALIKE_DOMAIN" }],
    },
  ]);

  assert.equal(multi.hasScans, true);
  assert.deepEqual(
    multi.observedThreatSignatures.map((s) => `${s.id}:${s.count}`),
    ["KYC_ACCOUNT_BLOCK_PHISHING:2", "MALFORMED_URL:1", "BRAND_LOOKALIKE_DOMAIN:1"]
  );
  assert.equal(multi.unverifiedSignatures.length, 0);

  const single = extractMonitoredThreatSignaturesSim([
    { explanation: "SUSPICIOUS", indicators: [{ indicator_type: "MALFORMED_URL" }] },
  ]);
  assert.deepEqual(single.observedThreatSignatures, [{ id: "MALFORMED_URL", kind: "observed_threat", count: 1 }]);
});

test("Monitored Signatures (2): Empty scan history and empty indicator arrays never infer detections", () => {
  const emptyHistory = extractMonitoredThreatSignaturesSim([]);
  assert.equal(emptyHistory.hasScans, false);
  assert.equal(emptyHistory.observedThreatSignatures.length, 0);
  assert.equal(emptyHistory.unverifiedSignatures.length, 0);

  const emptyIndicators = extractMonitoredThreatSignaturesSim([{ explanation: "SAFE", indicators: [] }]);
  assert.equal(emptyIndicators.hasScans, true);
  assert.equal(emptyIndicators.observedThreatSignatures.length, 0);
  assert.equal(emptyIndicators.unverifiedSignatures.length, 0);

  const nullInputs = extractMonitoredThreatSignaturesSim(null);
  assert.equal(nullInputs.hasScans, false);
});

test("Monitored Signatures (3): Unverified evidence is separated from observed threat detections", () => {
  const mixed = extractMonitoredThreatSignaturesSim([
    {
      explanation: "SUSPICIOUS",
      indicators: [
        { indicator_type: "UNVERIFIED_EVIDENCE_SOURCE" },
        { indicator_type: "KYC_ACCOUNT_BLOCK_PHISHING" },
      ],
    },
    {
      explanation: "UNVERIFIED_INCOMPLETE",
      indicators: [{ indicator_type: "EXECUTABLE_DOWNLOAD_LINK" }],
    },
  ]);

  assert.deepEqual(mixed.observedThreatSignatures.map((s) => s.id), ["KYC_ACCOUNT_BLOCK_PHISHING"]);
  assert.deepEqual(mixed.unverifiedSignatures.map((s) => s.id), [
    "UNVERIFIED_EVIDENCE_SOURCE",
    "EXECUTABLE_DOWNLOAD_LINK",
  ]);
});

test("Monitored Signatures (4): Overview.tsx and styles.css enforce stable keys, mobile wrapping, and interpretation notice", () => {
  const overviewSrc = fs.readFileSync(OVERVIEW_PATH, "utf8");
  const cssSrc = fs.readFileSync(STYLES_PATH, "utf8");

  assert.ok(overviewSrc.includes("extractMonitoredThreatSignatures"));
  assert.ok(overviewSrc.includes("key={key}") || overviewSrc.includes("key={sig.id}"));
  assert.ok(!overviewSrc.includes("detectedFlags.slice(0, 8).map((flag, idx) =>"));
  assert.ok(
    overviewSrc.includes("A low or empty scan history is not proof that a website, message, or payment is safe.")
  );
  assert.ok(cssSrc.includes("overflow-wrap: anywhere;"));
  assert.ok(cssSrc.includes("word-break: break-word;"));
});
