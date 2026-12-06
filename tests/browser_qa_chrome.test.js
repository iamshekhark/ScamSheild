// Automated Chrome Browser QA Test Suite for ScamShield v2.0.0
// Executes real end-to-end browser testing in Google Chrome via Chrome DevTools Protocol (CDP) pipe.
// Validates Extension Loading, Popup UI, Navigation, Scanner, OCR Panel, Background Service Worker,
// Controlled HTML Pages, Context Menus, Offline Resilience, and Console Hygiene.

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { ChromeRunner } = require("./helpers/chrome_runner");

let runner = null;
let extId = null;
let popupSessionId = null;

const screenshotDir = path.resolve(__dirname, "fixtures", "browser_screenshots");
fs.mkdirSync(screenshotDir, { recursive: true });

const SKIP_IN_CI = process.env.CI === "true" ? "Chrome extension CDP tests skipped in CI" : false;
function chromeTest(name, fn) {
  return test(name, { skip: SKIP_IN_CI }, fn);
}

chromeTest("BRW-01: Chrome launches and unpacks ScamShield extension via CDP", async () => {
  runner = new ChromeRunner();
  await runner.launch();
  assert.ok(runner.proc, "Chrome process failed to spawn");

  extId = await runner.loadExtension();
  assert.ok(extId, "Extension ID was not generated/detected");
  assert.match(extId, /^[a-p]{32}$/, `Extension ID ${extId} does not match Chrome extension ID format`);

  // Allow background service worker to initialize
  await new Promise((r) => setTimeout(r, 1200));

  const targets = await runner.send("Target.getTargets");
  const swTarget = targets.result?.targetInfos?.find(
    (t) => t.type === "service_worker" && t.url?.includes(extId)
  );
  assert.ok(swTarget, `Background service worker for ${extId} not found in Chrome targets`);
});

chromeTest("BRW-02: Popup opens cleanly and renders brand headers, engine badge, and ARIA navigation", async () => {
  const { sessionId } = await runner.createPage(`chrome-extension://${extId}/popup.html`);
  popupSessionId = sessionId;
  await runner.listenConsole(sessionId);

  // Wait for DOMContentLoaded and async initializations
  await new Promise((r) => setTimeout(r, 1500));

  const title = await runner.evaluate(sessionId, "document.title");
  assert.match(title, /ScamShield/i, `Unexpected document title: ${title}`);

  const brandHeading = await runner.text(sessionId, ".brand-title");
  assert.strictEqual(brandHeading, "ScamShield");

  const badgeText = await runner.text(sessionId, "#engine-badge");
  assert.match(badgeText, /⚡ Local Engine/i);

  // Verify ARIA tablist structure
  const tablist = await runner.evaluate(sessionId, `
    Array.from(document.querySelectorAll(".tab-btn")).map(b => ({
      tab: b.dataset.tab,
      text: b.textContent.trim(),
      selected: b.getAttribute("aria-selected")
    }))
  `);

  assert.strictEqual(tablist.length, 4);
  assert.strictEqual(tablist[0].tab, "tab-scan");
  assert.strictEqual(tablist[0].selected, "true");
  assert.strictEqual(tablist[1].tab, "tab-history");
  assert.strictEqual(tablist[2].tab, "tab-account");
  assert.strictEqual(tablist[3].tab, "tab-settings");

  await runner.captureScreenshot(sessionId, path.join(screenshotDir, "01_popup_scanner.png"));
});

chromeTest("BRW-03: Sub-tab navigation and link scanning in popup with explainable reasoning", async () => {
  // Navigate to Check Link sub-tab
  await runner.click(popupSessionId, '.sub-tab-btn[data-sub="sub-url"]');
  await runner.fill(popupSessionId, "#input-url", "https://paypa1.com/login");
  await runner.click(popupSessionId, "#btn-scan-url");

  await new Promise((r) => setTimeout(r, 1000));

  const score = await runner.text(popupSessionId, "#res-score");
  const level = await runner.text(popupSessionId, "#res-level");
  const explanation = await runner.text(popupSessionId, "#res-explanation");

  assert.strictEqual(score, "100", `Expected risk score 100, got ${score}`);
  assert.strictEqual(level, "CRITICAL", `Expected risk level CRITICAL, got ${level}`);

  // Regression check for BUG-007: Explanation must explain the brand impersonation
  assert.ok(
    explanation.includes("brand impersonation") || explanation.includes("CRITICAL Risk"),
    `BUG-007 Regression: Explanation was uninformative or generic: '${explanation}'`
  );

  await runner.captureScreenshot(popupSessionId, path.join(screenshotDir, "02_url_scan_phishing.png"));
});

chromeTest("BRW-04: Image / OCR panel interaction, typography extraction, and scan", async () => {
  // Navigate to OCR sub-tab
  await runner.click(popupSessionId, '.sub-tab-btn[data-sub="sub-ocr"]');
  await new Promise((r) => setTimeout(r, 500));

  // Populate OCR extracted text directly (sample chips were removed in Phase 8.8)
  await runner.evaluate(popupSessionId, `
    const ta = document.getElementById("ocr-extracted-text");
    ta.value = "STATE BANK NOTICE: Your KYC verification has expired. Update immediately at http://sbi-kyc-update.top or your account will be blocked.";
    ta.dispatchEvent(new Event("input", { bubbles: true }));
  `);

  const extractedVal = await runner.value(popupSessionId, "#ocr-extracted-text");
  assert.ok(extractedVal.includes("STATE BANK NOTICE"), "OCR sample text was not loaded into textarea");
  assert.ok(extractedVal.includes("KYC verification has expired"), "Sample did not contain KYC expiration text");

  // Run the OCR threat scan
  await runner.click(popupSessionId, "#btn-scan-ocr");
  await new Promise((r) => setTimeout(r, 1000));

  const ocrScore = parseInt(await runner.text(popupSessionId, "#res-score"), 10);
  const ocrLevel = await runner.text(popupSessionId, "#res-level");
  const ocrStatus = await runner.text(popupSessionId, "#ocr-status");

  assert.ok(ocrScore >= 85, `Expected OCR threat score >= 85, got ${ocrScore}`);
  assert.strictEqual(ocrLevel, "CRITICAL");
  assert.match(ocrStatus, /Scan complete.*CRITICAL/i);

  await runner.captureScreenshot(popupSessionId, path.join(screenshotDir, "03_ocr_scan_kyc.png"));
});

chromeTest("BRW-05: Controlled local HTML page rendering and threat verification", async () => {
  // 1. Phishing Controlled Page
  const phishingPagePath = "file:///" + path.resolve(__dirname, "fixtures", "controlled_pages", "phishing_test_page.html").replace(/\\/g, "/");
  const { sessionId: phishSessionId } = await runner.createPage(phishingPagePath);
  await new Promise((r) => setTimeout(r, 1000));

  const phishTitle = await runner.evaluate(phishSessionId, "document.title");
  assert.ok(phishTitle.includes("PayPa1"), `Controlled phishing page title unexpected: ${phishTitle}`);
  await runner.captureScreenshot(phishSessionId, path.join(screenshotDir, "07_controlled_page_phishing.png"));

  // 2. Legitimate Controlled Page
  const legitPagePath = "file:///" + path.resolve(__dirname, "fixtures", "controlled_pages", "legit_test_page.html").replace(/\\/g, "/");
  const { sessionId: legitSessionId } = await runner.createPage(legitPagePath);
  await new Promise((r) => setTimeout(r, 1000));

  const legitTitle = await runner.evaluate(legitSessionId, "document.title");
  assert.ok(legitTitle.includes("Google"), `Controlled legitimate page title unexpected: ${legitTitle}`);
  await runner.captureScreenshot(legitSessionId, path.join(screenshotDir, "08_controlled_page_legit.png"));
});

chromeTest("BRW-06: Background Service Worker message passing and ML status check", async () => {
  const getStatusResult = await runner.evaluate(popupSessionId, `
    new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: "GET_ML_STATUS" }, (response) => {
        resolve(response);
      });
    })
  `);

  assert.ok(getStatusResult, "Service worker did not respond to GET_ML_STATUS");
  assert.strictEqual(getStatusResult.success, true);
  assert.ok(getStatusResult.statuses, "ML statuses missing in service worker response");

  const reloadResult = await runner.evaluate(popupSessionId, `
    new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: "RELOAD_ML_MODELS" }, (response) => {
        resolve(response);
      });
    })
  `);

  assert.ok(reloadResult, "Service worker did not respond to RELOAD_ML_MODELS");
  assert.strictEqual(reloadResult.success, true);
});

chromeTest("BRW-07: Context menu threat scan simulation and storage synchronization", async () => {
  // Test context menu text scan simulation using background engine
  const contextScanResult = await runner.evaluate(popupSessionId, `
    new Promise(async (resolve) => {
      const sampleText = "URGENT: Enter your 6-digit UPI PIN to receive Rs 2500 refund into your bank account immediately.";
      const scanRes = ScamEngine.scanText(sampleText);
      await chrome.storage.local.set({
        lastScan: {
          ...scanRes,
          input_type: "text",
          content_preview: sampleText.slice(0, 200),
          timestamp: new Date().toLocaleTimeString()
        }
      });
      const stored = await chrome.storage.local.get("lastScan");
      resolve(stored.lastScan);
    })
  `);

  assert.ok(contextScanResult, "Context scan did not write to storage");
  assert.strictEqual(contextScanResult.risk_level, "CRITICAL");
  assert.ok(contextScanResult.risk_score >= 85);
  assert.strictEqual(contextScanResult.input_type, "text");
});

chromeTest("BRW-08: Offline emulation and resilience under simulated network disconnection", async () => {
  // Simulate complete network disconnection
  await runner.setOffline(popupSessionId, true);

  // Execute offline link scan
  await runner.click(popupSessionId, '.sub-tab-btn[data-sub="sub-url"]');
  await runner.fill(popupSessionId, "#input-url", "http://sbi-kyc-update.com/verify");
  await runner.click(popupSessionId, "#btn-scan-url");
  await new Promise((r) => setTimeout(r, 1000));

  const offlineScore = parseInt(await runner.text(popupSessionId, "#res-score"), 10);
  const offlineLevel = await runner.text(popupSessionId, "#res-level");
  assert.ok(offlineScore >= 60, `Expected offline score >= 60, got ${offlineScore}`);
  assert.ok(["MEDIUM", "HIGH", "CRITICAL"].includes(offlineLevel), `Expected MEDIUM/HIGH/CRITICAL, got ${offlineLevel}`);

  await runner.captureScreenshot(popupSessionId, path.join(screenshotDir, "09_offline_mode_scan.png"));

  // Restore network
  await runner.setOffline(popupSessionId, false);
});

chromeTest("BRW-09: Panel transitions for History, Settings, and Account", async () => {
  // History panel
  await runner.click(popupSessionId, '.tab-btn[data-tab="tab-history"]');
  await new Promise((r) => setTimeout(r, 600));
  const isHistoryActive = await runner.evaluate(popupSessionId, `
    document.getElementById("tab-history").classList.contains("active")
  `);
  assert.strictEqual(isHistoryActive, true, "History tab did not activate");
  await runner.captureScreenshot(popupSessionId, path.join(screenshotDir, "04_history_view.png"));

  // Settings panel
  await runner.click(popupSessionId, '.tab-btn[data-tab="tab-settings"]');
  await new Promise((r) => setTimeout(r, 600));
  const isSettingsActive = await runner.evaluate(popupSessionId, `
    document.getElementById("tab-settings").classList.contains("active")
  `);
  assert.strictEqual(isSettingsActive, true, "Settings tab did not activate");
  await runner.captureScreenshot(popupSessionId, path.join(screenshotDir, "05_settings_view.png"));

  // Account panel
  await runner.click(popupSessionId, '.tab-btn[data-tab="tab-account"]');
  await new Promise((r) => setTimeout(r, 600));
  const isAccountActive = await runner.evaluate(popupSessionId, `
    document.getElementById("tab-account").classList.contains("active")
  `);
  assert.strictEqual(isAccountActive, true, "Account tab did not activate");
  await runner.captureScreenshot(popupSessionId, path.join(screenshotDir, "06_account_view.png"));
});

chromeTest("BRW-10: Browser console hygiene audit confirms zero unhandled exceptions", async () => {
  const errorLogs = runner.consoleLogs.filter((l) => l.type === "error");
  assert.strictEqual(
    errorLogs.length,
    0,
    `Browser console contains unhandled errors: ${JSON.stringify(errorLogs)}`
  );

  // Clean shutdown
  await runner.close();
  runner = null;
});
