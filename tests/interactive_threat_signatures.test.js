import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const ROOT = process.cwd();
const TS_SOURCE_PATH = path.join(ROOT, "dashboard", "src", "lib", "threatSignatures.ts");
const OVERVIEW_PATH = path.join(ROOT, "dashboard", "src", "components", "Overview.tsx");
const SCAN_HISTORY_PATH = path.join(ROOT, "dashboard", "src", "components", "ScanHistory.tsx");
const APP_PATH = path.join(ROOT, "dashboard", "src", "App.tsx");
const STYLES_PATH = path.join(ROOT, "dashboard", "src", "styles.css");

function loadThreatSignaturesModule() {
  const tsPath = require.resolve("typescript", { paths: [ROOT, path.join(ROOT, "dashboard")] });
  const ts = require(tsPath);
  const source = fs.readFileSync(TS_SOURCE_PATH, "utf8");
  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2020,
      esModuleInterop: true,
    },
  });
  const mod = { exports: {} };
  const fn = new Function("exports", "module", transpiled.outputText);
  fn(mod.exports, mod);
  return mod.exports;
}

const {
  extractMonitoredThreatSignatures,
  filterMonitoredSignatures,
  formatSignatureTimestamp,
} = loadThreatSignaturesModule();

test("Interactive Signatures (1): Multiple observed signatures & distinct scan aggregation", () => {
  const summary = extractMonitoredThreatSignatures([
    {
      id: "scan-1",
      scan_type: "email",
      submitted_content: "Verify KYC now",
      normalized_domain: "kyc-verify.example",
      risk_score: 90,
      risk_level: "critical",
      detection_method: "hybrid",
      explanation: "Confirmed phishing lure",
      created_at: "2026-12-01T10:00:00Z",
      indicators: [
        {
          indicator_type: "KYC_ACCOUNT_BLOCK_PHISHING",
          description: "Claims account will be blocked without KYC",
          severity: "critical",
          confidence: 0.94,
        },
        {
          indicator_type: "MALFORMED_URL",
          description: "Malformed redirect link",
          severity: "high",
        },
      ],
    },
    {
      id: "scan-2",
      scan_type: "url",
      submitted_content: "https://brand-lookalike.example",
      normalized_domain: "brand-lookalike.example",
      risk_score: 82,
      risk_level: "high",
      detection_method: "rules",
      explanation: "Lookalike domain",
      created_at: "2026-12-02T12:30:00Z",
      indicators: [
        {
          indicator_type: "KYC_ACCOUNT_BLOCK_PHISHING",
          description: "Account suspension threat",
          severity: "high",
        },
        {
          indicator_type: "BRAND_LOOKALIKE_DOMAIN",
          description: "Typosquatting domain detected",
          severity: "high",
        },
      ],
    },
  ]);

  assert.equal(summary.hasScans, true);
  assert.equal(summary.unverifiedSignatures.length, 0);
  assert.deepEqual(
    summary.observedThreatSignatures.map((s) => `${s.id}:${s.count}`),
    ["KYC_ACCOUNT_BLOCK_PHISHING:2", "MALFORMED_URL:1", "BRAND_LOOKALIKE_DOMAIN:1"]
  );
  const kyc = summary.observedThreatSignatures[0];
  assert.deepEqual(kyc.scanIds, ["scan-1", "scan-2"]);
  assert.deepEqual(kyc.scanTypes, ["email", "url"]);
  assert.equal(kyc.occurrences[0].confidence, 0.94);
  assert.equal(kyc.occurrences[1].confidence, null);
  assert.ok(kyc.occurrences[1].unavailableFields.includes("Confidence score"));
});

test("Interactive Signatures (2): Single signature", () => {
  const summary = extractMonitoredThreatSignatures([
    {
      id: "scan-single",
      scan_type: "url",
      submitted_content: "https://example.invalid",
      risk_score: 70,
      risk_level: "high",
      detection_method: "rules",
      created_at: "2026-12-03T08:00:00Z",
      indicators: [{ indicator_type: "MALFORMED_URL", description: "Invalid port", severity: "high" }],
    },
  ]);

  assert.equal(summary.observedThreatSignatures.length, 1);
  assert.equal(summary.observedThreatSignatures[0].id, "MALFORMED_URL");
  assert.equal(summary.observedThreatSignatures[0].count, 1);
  assert.deepEqual(summary.observedThreatSignatures[0].scanIds, ["scan-single"]);
});

test("Interactive Signatures (3): Duplicate identical evidence within a single scan is deduplicated", () => {
  const summary = extractMonitoredThreatSignatures([
    {
      id: "scan-dup",
      scan_type: "email",
      submitted_content: "Urgent KYC",
      risk_score: 88,
      risk_level: "critical",
      detection_method: "rules",
      created_at: "2026-12-03T09:00:00Z",
      indicators: [
        { indicator_type: "KYC_ACCOUNT_BLOCK_PHISHING", description: "Same rule fired twice", severity: "critical" },
        { indicator_type: "KYC_ACCOUNT_BLOCK_PHISHING", description: "Same rule fired twice", severity: "critical" },
      ],
    },
  ]);

  assert.equal(summary.observedThreatSignatures.length, 1);
  assert.equal(summary.observedThreatSignatures[0].count, 1);
  assert.equal(summary.observedThreatSignatures[0].occurrences.length, 1);
});

test("Interactive Signatures (4): Empty scan history", () => {
  const empty = extractMonitoredThreatSignatures([]);
  assert.equal(empty.hasScans, false);
  assert.equal(empty.observedThreatSignatures.length, 0);
  assert.equal(empty.unverifiedSignatures.length, 0);
});

test("Interactive Signatures (5): Incomplete/unverified evidence stays separated from completed scans", () => {
  const summary = extractMonitoredThreatSignatures([
    {
      id: "scan-completed",
      scan_type: "url",
      submitted_content: "https://evil.example",
      risk_score: 85,
      risk_level: "critical",
      detection_method: "rules",
      explanation: "Completed static scan",
      created_at: "2026-12-04T10:00:00Z",
      indicators: [{ indicator_type: "BRAND_LOOKALIKE_DOMAIN", description: "Lookalike", severity: "high" }],
    },
    {
      id: "scan-incomplete",
      scan_type: "url",
      submitted_content: "https://timeout.example",
      risk_score: 0,
      risk_level: "low",
      detection_method: "rules",
      explanation: "UNVERIFIED_INCOMPLETE",
      created_at: "2026-12-04T11:00:00Z",
      indicators: [
        { indicator_type: "UNVERIFIED_EVIDENCE_SOURCE", description: "Upstream timeout", severity: "low" },
        { indicator_type: "BRAND_LOOKALIKE_DOMAIN", description: "Unverified partial match", severity: "medium" },
      ],
    },
  ]);

  assert.equal(summary.observedThreatSignatures.length, 1);
  assert.equal(summary.observedThreatSignatures[0].id, "BRAND_LOOKALIKE_DOMAIN");
  assert.deepEqual(summary.observedThreatSignatures[0].scanIds, ["scan-completed"]);

  assert.equal(summary.unverifiedSignatures.length, 2);
  const unverifiedSource = summary.unverifiedSignatures.find((s) => s.id === "UNVERIFIED_EVIDENCE_SOURCE");
  assert.ok(unverifiedSource);
  assert.match(unverifiedSource.occurrences[0].unverifiedReason, /UNVERIFIED_INCOMPLETE/);
  assert.ok(unverifiedSource.occurrences[0].unavailableFields.includes("Confirmed threat classification"));
});

test("Interactive Signatures (6 & 7): Missing timestamps and missing scan IDs are handled without fabrication", () => {
  const summary = extractMonitoredThreatSignatures([
    {
      id: "",
      scan_type: "text",
      submitted_content: "Suspicious SMS",
      risk_score: 55,
      risk_level: "medium",
      detection_method: "rules",
      created_at: "not-a-valid-date",
      indicators: [{ indicator_type: "OTP_INTERCEPT_LURE", description: "Requests OTP", severity: "medium" }],
    },
  ]);

  assert.equal(summary.observedThreatSignatures.length, 1);
  const sig = summary.observedThreatSignatures[0];
  assert.deepEqual(sig.scanIds, []);
  assert.equal(sig.occurrences[0].scanId, null);
  assert.equal(sig.occurrences[0].createdAt, null);
  assert.equal(formatSignatureTimestamp(sig.occurrences[0].createdAt), "Timestamp unavailable");
  assert.ok(sig.occurrences[0].unavailableFields.includes("Scan ID"));
  assert.ok(sig.occurrences[0].unavailableFields.includes("Detection timestamp"));
});

test("Interactive Signatures (8): Search and filters", () => {
  const summary = extractMonitoredThreatSignatures([
    {
      id: "scan-a",
      scan_type: "email",
      submitted_content: "KYC alert",
      normalized_domain: "mail-kyc.example",
      risk_score: 90,
      risk_level: "critical",
      detection_method: "rules",
      created_at: "2026-12-04T12:00:00Z",
      indicators: [{ indicator_type: "KYC_ACCOUNT_BLOCK_PHISHING", description: "KYC lure", severity: "critical" }],
    },
    {
      id: "scan-b",
      scan_type: "url",
      submitted_content: "https://unverified.example",
      risk_score: 0,
      risk_level: "low",
      detection_method: "rules",
      explanation: "UNVERIFIED_INCOMPLETE",
      created_at: "2026-12-04T13:00:00Z",
      indicators: [{ indicator_type: "UNVERIFIED_EVIDENCE_SOURCE", description: "Fetch failed", severity: "low" }],
    },
  ]);

  const bySearch = filterMonitoredSignatures(summary, {
    searchQuery: "mail-kyc",
    statusFilter: "all",
    signatureFilter: "all",
  });
  assert.equal(bySearch.observed.length, 1);
  assert.equal(bySearch.unverified.length, 0);
  assert.equal(bySearch.hasActiveFilters, true);

  const byStatus = filterMonitoredSignatures(summary, {
    searchQuery: "",
    statusFilter: "unverified_or_incomplete",
    signatureFilter: "all",
  });
  assert.equal(byStatus.observed.length, 0);
  assert.equal(byStatus.unverified.length, 1);

  const bySignature = filterMonitoredSignatures(summary, {
    searchQuery: "",
    statusFilter: "all",
    signatureFilter: "KYC_ACCOUNT_BLOCK_PHISHING",
  });
  assert.equal(bySignature.totalMatching, 1);
  assert.equal(bySignature.observed[0].id, "KYC_ACCOUNT_BLOCK_PHISHING");

  const noMatch = filterMonitoredSignatures(summary, {
    searchQuery: "nonexistent-xyz",
    statusFilter: "all",
    signatureFilter: "all",
  });
  assert.equal(noMatch.totalMatching, 0);
  assert.equal(noMatch.hasActiveFilters, true);
});

test("Interactive Signatures (9): Expand/collapse, navigation, accessibility, and mobile CSS checks", () => {
  const overviewSrc = fs.readFileSync(OVERVIEW_PATH, "utf8");
  const scanHistorySrc = fs.readFileSync(SCAN_HISTORY_PATH, "utf8");
  const appSrc = fs.readFileSync(APP_PATH, "utf8");
  const stylesSrc = fs.readFileSync(STYLES_PATH, "utf8");

  // Expand/collapse & accessibility in Overview.tsx
  assert.match(overviewSrc, /aria-expanded=\{isExpanded\}/);
  assert.match(overviewSrc, /aria-controls=\{panelId\}/);
  assert.match(overviewSrc, /toggleSignatureExpanded/);
  assert.match(overviewSrc, /clearSignatureFilters/);
  assert.match(overviewSrc, /Open Scan Details/);
  assert.match(overviewSrc, /A low or empty scan history is not proof that a website, message, or payment is safe\./);

  // Navigation wiring in App.tsx and ScanHistory.tsx
  assert.match(appSrc, /onOpenScanDetails/);
  assert.match(appSrc, /initialSelectedScanId=\{focusedScanId\}/);
  assert.match(scanHistorySrc, /initialSelectedScanId/);

  // Responsive and focus-visible CSS rules
  assert.match(stylesSrc, /\.signature-controls/);
  assert.match(stylesSrc, /\.signature-toggle:focus-visible/);
  assert.match(stylesSrc, /\.signature-card/);
  assert.match(stylesSrc, /overflow-wrap:\s*anywhere/);
});
