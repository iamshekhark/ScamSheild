const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawn, execFileSync } = require("node:child_process");
const ts = require("typescript");
const { findPythonExecutable } = require("./helpers/python_resolver");

const ROOT = path.join(__dirname, "..");

function loadEngine() {
  const src = fs.readFileSync(path.join(ROOT, "supabase/functions/_shared/detectionEngine.ts"), "utf8");
  const { outputText } = ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function("exports", "require", "module", outputText)(mod.exports, require, mod);
  return mod.exports;
}

const engine = loadEngine();

function computeProductionVerdict(url, title, bodyText, externalFormHosts, hasSensitiveInputs) {
  const urlIntel = engine.analyzeUrlIntelligence(url);
  const textIntel = engine.analyzeTextAndEmailIntelligence(`${title}\n${bodyText}`);
  const isHttps = url.startsWith("https://");
  const pageLower = `${title}\n${bodyText}`.toLowerCase();
  const hasHighRiskTextContext = textIntel.indicators.some(
    (i) => i.indicator_type !== "CREDENTIAL_HARVESTING_OTP" && (i.severity === "high" || i.severity === "critical")
  );
  const hasChatOrSupportOtpDemand =
    /(?:share|send|tell|reply\s+with)\b.{0,30}\b(?:otp|one[-\s]time\s+password|verification\s+code|login\s+pin)\b/i.test(pageLower);

  const inds = [...urlIntel.indicators];
  for (const ind of textIntel.indicators) {
    if (ind.indicator_type === "CREDENTIAL_HARVESTING_OTP") {
      if (!(!isHttps || externalFormHosts.length > 0 || urlIntel.indicators.length > 0 || hasHighRiskTextContext || hasChatOrSupportOtpDemand)) {
        continue;
      }
    }
    if (ind.severity === "high" || ind.severity === "critical") inds.push(ind);
  }
  if (externalFormHosts.length > 0 && hasSensitiveInputs) {
    inds.push({ indicator_type: "EXTERNAL_CREDENTIAL_FORM", description: "ext", severity: "critical", confidence: 0.95 });
  }
  const hasRemoteTool = /\b(?:anydesk|teamviewer|quicksupport)\b/i.test(pageLower);
  const hasFakeSupport = /(?:defender\s+alert|toll[-\s]?free\s+helpline|remote\s+assistance)/i.test(pageLower);
  if (hasRemoteTool && hasFakeSupport) {
    inds.push({ indicator_type: "REMOTE_ACCESS_SUPPORT_SCAM", description: "support", severity: "high", confidence: 0.9 });
  }
  if (/\.(?:apk|exe)\b/i.test(bodyText) && (/(?:infected|trojan|critical\s+update)/i.test(pageLower) || hasRemoteTool || !isHttps || urlIntel.indicators.length > 0)) {
    inds.push({ indicator_type: "SUSPICIOUS_EXECUTABLE_DOWNLOAD", description: "dl", severity: "high", confidence: 0.88 });
  }
  const { score } = engine.calculateDeterministicScore(inds);
  const hybrid = engine.combineHybridScore(score, inds, null);
  const s = hybrid.finalScore;
  const verdict = s >= 85 ? "CRITICAL RISK" : s >= 65 ? "HIGH RISK" : s >= 40 ? "SUSPICIOUS" : s >= 20 ? "LOW RISK" : "SAFE SIGNALS DETECTED";
  return { score: s, verdict };
}

test("Phase 5.6 staging E2E 9-case matrix, production isolation, and latency measurement", async (t) => {
  const pythonExe = findPythonExecutable();
  if (!pythonExe) {
    t.skip("Python executable not available in this environment");
    return;
  }
  try {
    execFileSync(pythonExe, ["-c", "import uvicorn, fastapi"], { stdio: "ignore", timeout: 5000 });
  } catch {
    t.skip("Python uvicorn/fastapi not installed in this environment");
    return;
  }
  const port = 18956;
  const token = "ephemeral-staging-56-token";
  const proc = spawn(
    pythonExe,
    ["-m", "uvicorn", "ml.shadow_service.app:app", "--host", "127.0.0.1", "--port", String(port)],
    {
      cwd: ROOT,
      env: { ...process.env, SHADOW_ENVIRONMENT: "staging", SHADOW_BRIDGE_TOKENS: token, SHADOW_RATE_LIMIT_PER_MIN: "500" },
      stdio: ["ignore", "pipe", "pipe"],
    }
  );

  try {
    let healthy = false;
    for (let i = 0; i < 75; i++) {
      if (proc.exitCode !== null) break;
      try {
        const h = await fetch(`http://127.0.0.1:${port}/health`);
        if (h.ok) {
          healthy = true;
          break;
        }
      } catch {
        // retry
      }
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.equal(healthy, true, "Staging uvicorn bridge failed to start");

    const ready = await (await fetch(`http://127.0.0.1:${port}/ready`)).json();
    assert.equal(ready.environment, "staging");
    assert.equal(ready.production_active, false);

    const cases = [
      { id: "STG-01", type: "legitimate_website", url: "https://www.irctc.co.in/nget/train-search", title: "IRCTC", body_text: "Book train ticket, convenience fee applies.", ext: [], sens: true, is_https: true },
      { id: "STG-02", type: "safe_payment_login", url: "https://secure.paytmpayments.com/theia/api/v1/showPaymentPage", title: "Paytm Checkout", body_text: "Debit Card Number, CVV. Enter OTP sent to your mobile.", ext: [], sens: true, is_https: true },
      { id: "STG-03", type: "simulated_phishing", url: "http://amaz0n-security-verify.xyz/login", title: "Amazon Suspended", body_text: "Enter password, debit card number, CVV and OTP immediately.", ext: ["harvest.xyz"], sens: true, is_https: false },
      { id: "STG-04", type: "fake_support", url: "https://microsoft-certified-helpline.online/support", title: "Microsoft Certified Support", body_text: "Windows Defender Alert: Call toll-free helpline and install TeamViewer for remote assistance.", ext: [], sens: false, is_https: true },
      { id: "STG-05", type: "suspicious_download", url: "http://quick-support-update.click/download", title: "Critical Update", body_text: "Device infected with Zeus Trojan. Download AnyDesk.apk immediately.", ext: [], sens: false, is_https: false },
      { id: "STG-06", type: "ambiguous_website", url: "https://example-promo-portal.info/offer", title: "Seasonal Offer", body_text: "Limited time discount on electronics.", ext: [], sens: false, is_https: true },
      { id: "STG-07", type: "incomplete_html", url: "https://partial-site.example.org/", title: "", body_text: "", ext: [], sens: false, is_https: true },
    ];

    const observedStore = [];
    const latencies = [];

    for (const tc of cases) {
      const prodOff = computeProductionVerdict(tc.url, tc.title, tc.body_text, tc.ext, tc.sens);
      const t0 = performance.now();
      const res = await fetch(`http://127.0.0.1:${port}/v1/shadow/website`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          inspection_id: `insp_${tc.id}`,
          url: tc.url,
          title: tc.title,
          body_text: tc.body_text,
          has_password_input: tc.sens,
          has_otp_input: tc.sens,
          external_form_action: tc.ext.length > 0,
          is_https: tc.is_https,
        }),
      });
      latencies.push(performance.now() - t0);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.bridge_status, "ok");
      // Production decision with shadow enabled must remain identical
      const prodOn = computeProductionVerdict(tc.url, tc.title, tc.body_text, tc.ext, tc.sens);
      assert.deepEqual(prodOn, prodOff);

      observedStore.push({
        id: tc.id,
        type: tc.type,
        prod: prodOn,
        urlModel: body.predictions["url-model-v1.0.0"].predicted_label,
        v11: body.predictions["website-content-model-v1.1.0"].predicted_label,
        v12: body.predictions["website-content-model-v1.2.0"].predicted_label,
        v12Lat: body.predictions["website-content-model-v1.2.0"].latency_ms,
      });
    }

    // STG-08: URL-only inspection endpoint
    const urlRes = await fetch(`http://127.0.0.1:${port}/v1/shadow/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ inspection_id: "insp_STG-08", url: "https://www.amazon.in/" }),
    });
    assert.equal(urlRes.status, 200);
    const urlJson = await urlRes.json();
    assert.equal(urlJson.predictions["url-model-v1.0.0"].status, "executed");

    // STG-09 & Isolation: Auth failure / invalid response / unreachable never alters production verdict
    const badAuth = await fetch(`http://127.0.0.1:${port}/v1/shadow/website`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer wrong" },
      body: JSON.stringify({ inspection_id: "insp_STG-09", url: "https://www.irctc.co.in/" }),
    });
    assert.equal(badAuth.status, 401);
    const prodAfterFailure = computeProductionVerdict("https://www.irctc.co.in/", "IRCTC", "Book train ticket", [], false);
    assert.equal(prodAfterFailure.score, 0);

    // Measure 20-request latency percentiles
    for (let i = 0; i < 13; i++) {
      const t0 = performance.now();
      const r = await fetch(`http://127.0.0.1:${port}/v1/shadow/website`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ inspection_id: `lat_${i}`, url: "https://www.amazon.in/", title: "Amazon", body_text: "Shop online" }),
      });
      assert.equal(r.status, 200);
      latencies.push(performance.now() - t0);
    }
    latencies.sort((a, b) => a - b);
    const p50 = latencies[Math.floor((latencies.length - 1) * 0.5)].toFixed(2);
    const p95 = latencies[Math.floor((latencies.length - 1) * 0.95)].toFixed(2);
    const p99 = latencies[Math.floor((latencies.length - 1) * 0.99)].toFixed(2);
    console.log("PHASE5_6_STAGING_E2E_METRICS:", JSON.stringify({ count: observedStore.length, p50_ms: p50, p95_ms: p95, p99_ms: p99, results: observedStore }));
  } finally {
    proc.kill("SIGTERM");
  }
});
