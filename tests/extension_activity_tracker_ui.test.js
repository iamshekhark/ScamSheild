const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

test("Extension Activity Tracker UI rename preserves backend contracts and Website Inspector labels", () => {
  const appSrc = fs.readFileSync(path.resolve(__dirname, "../dashboard/src/App.tsx"), "utf8");
  const activitySrc = fs.readFileSync(path.resolve(__dirname, "../dashboard/src/components/WebsiteActivity.tsx"), "utf8");
  const connectSrc = fs.readFileSync(path.resolve(__dirname, "../dashboard/src/components/ExtensionConnect.tsx"), "utf8");
  const popupHtml = fs.readFileSync(path.resolve(__dirname, "../extension/popup.html"), "utf8");

  assert.ok(appSrc.includes("Extension Activity Tracker"));
  assert.ok(appSrc.includes("Website Inspector"));
  assert.ok(appSrc.includes("Website Safety Inspector"));

  assert.ok(activitySrc.includes(">Extension Activity Tracker<"));
  assert.ok(activitySrc.includes("Monitor browser activity, detected risks, and ScamShield protection events"));
  assert.ok(!activitySrc.includes("Website Activity & Risk Log"));
  assert.ok(activitySrc.includes('"website_visit_events"'));
  assert.ok(activitySrc.includes('"extension-sync"'));

  assert.ok(connectSrc.includes("View Extension Activity"));
  assert.ok(popupHtml.includes("EXTENSION ACTIVITY SYNC (OPT-IN)"));
});
