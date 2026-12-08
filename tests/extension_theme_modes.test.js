const test = require("node:test");
const assert = require("node:assert/strict");
const { ChromeRunner } = require("./helpers/chrome_runner");

const SKIP_IN_CI = process.env.CI === "true" ? "Chrome extension CDP tests skipped in CI" : false;

test("Extension Theme Modes: Light, Dark, System (CDP media emulation), Persistence, and Zero Console/Overflow Errors", { skip: SKIP_IN_CI }, async () => {
  const runner = new ChromeRunner();
  try {
    await runner.launch();
    const extId = await runner.loadExtension();
    assert.ok(extId, "Extension ID should be generated");

    await new Promise((r) => setTimeout(r, 800));
    const popupUrl = `chrome-extension://${extId}/popup.html`;
    const { sessionId } = await runner.createPage(popupUrl);
    await runner.listenConsole(sessionId);

    await runner.send("Emulation.setDeviceMetricsOverride", {
      width: 390,
      height: 590,
      deviceScaleFactor: 1,
      mobile: false,
    }, sessionId);

    await new Promise((r) => setTimeout(r, 600));

    // 1. Open Settings tab and switch to Light Mode
    await runner.evaluate(sessionId, `document.querySelector('[data-tab="tab-settings"]').click()`);
    await runner.evaluate(sessionId, `document.querySelector('[data-theme-value="light"]').click()`);
    await new Promise((r) => setTimeout(r, 200));

    const lightState = await runner.evaluate(sessionId, `({
      theme: document.documentElement.getAttribute('data-theme'),
      pref: document.documentElement.dataset.themePreference,
      pressed: document.querySelector('[data-theme-value="light"]').getAttribute('aria-pressed'),
      bg: getComputedStyle(document.body).backgroundColor,
      overflow: document.documentElement.scrollWidth > window.innerWidth
    })`);
    assert.equal(lightState.theme, "light");
    assert.equal(lightState.pref, "light");
    assert.equal(lightState.pressed, "true");
    assert.equal(lightState.bg, "rgb(243, 246, 251)");
    assert.equal(lightState.overflow, false);

    // 2. Reload popup to verify persistence across close/reopen
    await runner.send("Page.reload", { ignoreCache: false }, sessionId);
    await new Promise((r) => setTimeout(r, 600));
    const persistedLight = await runner.evaluate(sessionId, `({
      theme: document.documentElement.getAttribute('data-theme'),
      pref: document.documentElement.dataset.themePreference
    })`);
    assert.equal(persistedLight.theme, "light");
    assert.equal(persistedLight.pref, "light");

    // 3. Switch to Dark Mode and check all main tabs & sub-tabs for horizontal overflow
    await runner.evaluate(sessionId, `document.querySelector('[data-tab="tab-settings"]').click()`);
    await runner.evaluate(sessionId, `document.querySelector('[data-theme-value="dark"]').click()`);
    await new Promise((r) => setTimeout(r, 200));

    const darkState = await runner.evaluate(sessionId, `({
      theme: document.documentElement.getAttribute('data-theme'),
      bg: getComputedStyle(document.body).backgroundColor,
      overflow: document.documentElement.scrollWidth > window.innerWidth
    })`);
    assert.equal(darkState.theme, "dark");
    assert.equal(darkState.bg, "rgb(6, 9, 19)");
    assert.equal(darkState.overflow, false);

    for (const tab of ["tab-scan", "tab-history", "tab-account", "tab-settings"]) {
      const ov = await runner.evaluate(sessionId, `(() => {
        document.querySelector('[data-tab="${tab}"]').click();
        return document.documentElement.scrollWidth > window.innerWidth;
      })()`);
      assert.equal(ov, false, `No horizontal overflow on ${tab}`);
    }

    // 4. Switch to System Mode and emulate OS Light & Dark appearance
    await runner.evaluate(sessionId, `document.querySelector('[data-tab="tab-settings"]').click()`);
    await runner.evaluate(sessionId, `document.querySelector('[data-theme-value="system"]').click()`);
    await new Promise((r) => setTimeout(r, 200));

    await runner.send("Emulation.setEmulatedMedia", {
      features: [{ name: "prefers-color-scheme", value: "light" }],
    }, sessionId);
    await new Promise((r) => setTimeout(r, 200));
    const sysLight = await runner.evaluate(sessionId, `document.documentElement.getAttribute('data-theme')`);
    assert.equal(sysLight, "light");

    await runner.send("Emulation.setEmulatedMedia", {
      features: [{ name: "prefers-color-scheme", value: "dark" }],
    }, sessionId);
    await new Promise((r) => setTimeout(r, 200));
    const sysDark = await runner.evaluate(sessionId, `document.documentElement.getAttribute('data-theme')`);
    assert.equal(sysDark, "dark");

    const errors = (runner.consoleLogs || []).filter((l) => l.type === "error" || l.type === "exception");
    assert.equal(errors.length, 0, `Unexpected console/page errors: ${JSON.stringify(errors)}`);
  } finally {
    await runner.close();
  }
});
