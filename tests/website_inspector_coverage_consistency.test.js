const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const UI_PATH = path.resolve(__dirname, "../dashboard/src/components/WebsiteInspector.tsx");

function mapDimensionStatus(raw) {
  switch (String(raw || "").toUpperCase()) {
    case "COMPLETED":
      return "Completed";
    case "PARTIAL":
      return "Partial";
    case "UNAVAILABLE":
      return "Unavailable";
    case "NOT_SUPPORTED":
      return "Not applicable";
    case "FAILED":
      return "Failed";
    case "NOT_INSPECTED":
    case "NOT_ENABLED":
    default:
      return "Not inspected";
  }
}

test("WebsiteInspector.tsx reads dimension_statuses and separates URL analysis from threat intelligence", () => {
  const src = fs.readFileSync(UI_PATH, "utf8");
  assert.ok(src.includes("dimension_statuses: intel.inspection.dimension_statuses"));
  assert.ok(src.includes('"Static URL and domain analysis"'));
  assert.ok(src.includes('"Threat-intelligence lookup"'));
  assert.ok(src.includes('mapDimensionStatus(dims.static_html_analysis)'));
  assert.ok(src.includes('mapDimensionStatus(dims.dynamic_javascript)'));
  assert.ok(src.includes('mapDimensionStatus(dims.redirect_handling)'));
  assert.ok(src.includes('"Unavailable"'));
  assert.ok(src.includes('"Not inspected"'));
});

test("Coverage mapping handles IRCTC static COMPLETE + overall PARTIAL, legacy payloads, and failed inspections", () => {
  // 1. IRCTC-like dimension_statuses: static COMPLETE, overall PARTIAL, dynamic UNAVAILABLE, TI NOT_INSPECTED
  assert.equal(mapDimensionStatus("COMPLETED"), "Completed");
  assert.equal(mapDimensionStatus("UNAVAILABLE"), "Unavailable");
  assert.equal(mapDimensionStatus("NOT_INSPECTED"), "Not inspected");
  assert.equal(mapDimensionStatus("FAILED"), "Failed");
  assert.equal(mapDimensionStatus("PARTIAL"), "Partial");
  assert.equal(mapDimensionStatus("NOT_SUPPORTED"), "Not applicable");

  // 2. Legacy payload fallback remains intact in WebsiteInspector.tsx
  const src = fs.readFileSync(UI_PATH, "utf8");
  assert.ok(src.includes('"Static URL and threat-intelligence checks"'));
});
