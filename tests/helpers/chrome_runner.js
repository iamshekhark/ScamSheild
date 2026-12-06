// Chrome Headless CDP Automation Runner
// Communicates directly with Chrome via Remote Debugging Pipe (fd 3 & 4)
// Zero external network dependencies, pure Node.js

const { spawn } = require("node:child_process");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");

class ChromeRunner {
  constructor(options = {}) {
    this.chromePath = options.chromePath || "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
    this.extensionPath = options.extensionPath || path.resolve(__dirname, "..", "..", "extension");
    this.userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "scamshield-chrome-qa-"));
    this.customArgs = options.args || [];
    this.proc = null;
    this.msgId = 1;
    this.callbacks = new Map();
    this.eventListeners = new Map();
    this.buffer = "";
    this.extensionId = null;
    this.consoleLogs = [];
  }

  async launch() {
    if (!fs.existsSync(this.chromePath)) {
      throw new Error(`Chrome executable not found at: ${this.chromePath}`);
    }

    const defaultArgs = [
      "--headless=new",
      "--no-sandbox",
      "--disable-setuid-sandbox",
      "--disable-crash-reporter",
      "--remote-debugging-pipe",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--enable-unsafe-extension-debugging",
      `--user-data-dir=${this.userDataDir}`
    ];

    const args = [...defaultArgs, ...this.customArgs];

    this.proc = spawn(this.chromePath, args, {
      stdio: ["ignore", "pipe", "pipe", "pipe", "pipe"]
    });

    const inPipe = this.proc.stdio[3];
    const outPipe = this.proc.stdio[4];
    this.inPipe = inPipe;

    outPipe.on("data", (chunk) => {
      this.buffer += chunk.toString();
      const parts = this.buffer.split("\0");
      while (parts.length > 1) {
        const raw = parts.shift();
        if (raw) {
          try {
            const msg = JSON.parse(raw);
            if (msg.id && this.callbacks.has(msg.id)) {
              this.callbacks.get(msg.id)(msg);
              this.callbacks.delete(msg.id);
            } else if (msg.method) {
              const listeners = this.eventListeners.get(msg.method) || [];
              listeners.forEach((fn) => fn(msg.params));
            }
          } catch (e) {
            console.warn("[ChromeRunner] Message parse error:", e);
          }
        }
      }
    });

    // Wait for Chrome to initialize
    await new Promise((r) => setTimeout(r, 2000));

    // Enable target discovery
    await this.send("Target.setDiscoverTargets", { discover: true });

    // Find extension ID
    const targets = await this.send("Target.getTargets");
    for (const t of targets.result?.targetInfos || []) {
      if (t.url && t.url.startsWith("chrome-extension://")) {
        const match = t.url.match(/chrome-extension:\/\/([a-z0-9_-]+)/i);
        if (match) {
          this.extensionId = match[1];
          break;
        }
      }
    }

    return this;
  }

  send(method, params = {}, sessionId = null) {
    return new Promise((resolve, reject) => {
      if (!this.inPipe) return reject(new Error("Chrome is not running"));
      const id = this.msgId++;
      this.callbacks.set(id, resolve);
      const payload = { id, method, params };
      if (sessionId) payload.sessionId = sessionId;
      this.inPipe.write(JSON.stringify(payload) + "\0");
    });
  }

  on(event, handler) {
    if (!this.eventListeners.has(event)) {
      this.eventListeners.set(event, []);
    }
    this.eventListeners.get(event).push(handler);
  }

  async attachToTarget(targetId) {
    const res = await this.send("Target.attachToTarget", { targetId, flatten: true });
    return res.result?.sessionId;
  }

  async createPage(url = "about:blank") {
    const res = await this.send("Target.createTarget", { url });
    const targetId = res.result?.targetId;
    const sessionId = await this.attachToTarget(targetId);
    await this.send("Page.enable", {}, sessionId);
    await this.send("Runtime.enable", {}, sessionId);
    return { targetId, sessionId };
  }

  async evaluate(sessionId, expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true
    }, sessionId);
    if (res.result?.exceptionDetails) {
      throw new Error("Evaluation error: " + JSON.stringify(res.result.exceptionDetails));
    }
    return res.result?.result?.value;
  }

  async loadExtension(extPath = this.extensionPath) {
    const res = await this.send("Extensions.loadUnpacked", { path: extPath });
    if (res.result?.id) {
      this.extensionId = res.result.id;
    }
    return this.extensionId;
  }

  async listenConsole(sessionId) {
    await this.send("Runtime.enable", {}, sessionId);
    this.on("Runtime.consoleAPICalled", (params) => {
      const text = params.args ? params.args.map((a) => a.value ?? a.description ?? "").join(" ") : "";
      this.consoleLogs.push({ type: params.type, text, timestamp: Date.now() });
    });
    this.on("Runtime.exceptionThrown", (params) => {
      const desc = params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || "Unknown exception";
      this.consoleLogs.push({ type: "error", text: desc, timestamp: Date.now() });
    });
  }

  async click(sessionId, selector) {
    const code = `
      (() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        if (!el) throw new Error("Element not found for click: " + ${JSON.stringify(selector)});
        el.scrollIntoView({ block: "center" });
        el.click();
        return true;
      })()
    `;
    return await this.evaluate(sessionId, code);
  }

  async fill(sessionId, selector, text) {
    const code = `
      (() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        if (!el) throw new Error("Element not found for fill: " + ${JSON.stringify(selector)});
        el.value = ${JSON.stringify(text)};
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        return true;
      })()
    `;
    return await this.evaluate(sessionId, code);
  }

  async text(sessionId, selector) {
    const code = `document.querySelector(${JSON.stringify(selector)})?.textContent?.trim() || ""`;
    return await this.evaluate(sessionId, code);
  }

  async value(sessionId, selector) {
    const code = `document.querySelector(${JSON.stringify(selector)})?.value || ""`;
    return await this.evaluate(sessionId, code);
  }

  async waitForSelector(sessionId, selector, timeoutMs = 5000) {
    const startTime = Date.now();
    while (Date.now() - startTime < timeoutMs) {
      const exists = await this.evaluate(sessionId, `!!document.querySelector(${JSON.stringify(selector)})`);
      if (exists) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`Timeout waiting for selector: ${selector}`);
  }

  async setOffline(sessionId, isOffline) {
    await this.send("Network.enable", {}, sessionId);
    await this.send("Network.emulateNetworkConditions", {
      offline: Boolean(isOffline),
      latency: 0,
      downloadThroughput: isOffline ? 0 : -1,
      uploadThroughput: isOffline ? 0 : -1
    }, sessionId);
  }

  async captureScreenshot(sessionId, filePath) {
    const res = await this.send("Page.captureScreenshot", { format: "png" }, sessionId);
    const base64Data = res.result?.data;
    if (base64Data && filePath) {
      const dir = path.dirname(filePath);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(filePath, Buffer.from(base64Data, "base64"));
    }
    return base64Data;
  }

  async close() {
    if (this.proc) {
      this.proc.kill();
      this.proc = null;
    }
    try {
      if (fs.existsSync(this.userDataDir)) {
        fs.rmSync(this.userDataDir, { recursive: true, force: true });
      }
    } catch {}
  }
}

module.exports = { ChromeRunner };
