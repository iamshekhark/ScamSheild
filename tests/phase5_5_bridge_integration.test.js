const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawn, execFileSync } = require("node:child_process");
const { findPythonExecutable } = require("./helpers/python_resolver");

const ROOT = path.join(__dirname, "..");

test("inspect-website Edge Function integrates shadow bridge non-blockingly with bounded timeout", () => {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  assert.match(fnSrc, /SHADOW_BRIDGE_URL/);
  assert.match(fnSrc, /SHADOW_BRIDGE_TOKEN/);
  assert.match(fnSrc, /\/v1\/shadow\/website/);
  assert.match(fnSrc, /shadow-feature-contract-v1/);
  assert.match(fnSrc, /setTimeout\(\(\) => bridgeCtrl\.abort\(\), 1500\)/);
  assert.match(fnSrc, /bridge_timeout/);
  assert.match(fnSrc, /bridge_unreachable/);
  // Must not expose secrets to dashboard or extension
  const uiSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/ShadowEvaluation.tsx"), "utf8");
  assert.doesNotMatch(uiSrc, /SHADOW_BRIDGE_TOKEN/);
  assert.match(uiSrc, /Bridge Health/);
});

test("Live operational integration: Node client -> running FastAPI uvicorn shadow bridge", async (t) => {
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
  const port = 18955;
  const token = "ephemeral-phase55-test-secret";
  const proc = spawn(
    pythonExe,
    ["-m", "uvicorn", "ml.shadow_service.app:app", "--host", "127.0.0.1", "--port", String(port)],
    {
      cwd: ROOT,
      env: { ...process.env, SHADOW_BRIDGE_TOKEN: token },
      stdio: ["ignore", "pipe", "pipe"],
    }
  );

  try {
    // Wait for /health (allow up to 15s for Python/scikit-learn cold start under parallel test load)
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
    assert.equal(healthy, true, "Shadow bridge uvicorn process failed to start");

    const readyRes = await fetch(`http://127.0.0.1:${port}/ready`);
    assert.equal(readyRes.status, 200);
    const readyJson = await readyRes.json();
    assert.equal(readyJson.ready, true);
    assert.equal(readyJson.production_active, false);
    assert.equal(readyJson.feature_contract_version, "shadow-feature-contract-v1");

    // Unauthorized request rejected
    const unauth = await fetch(`http://127.0.0.1:${port}/v1/shadow/website`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ inspection_id: "insp_unauth", url: "https://www.amazon.in/" }),
    });
    assert.equal(unauth.status, 401);

    // Authorized request succeeds for all 3 shadow models
    const authRes = await fetch(`http://127.0.0.1:${port}/v1/shadow/website`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        inspection_id: "insp_live_1",
        url: "http://amaz0n-security-verify.xyz/login",
        title: "Amazon Suspended",
        body_text: "Enter password, debit card number, CVV and OTP immediately.",
        has_password_input: true,
        has_otp_input: true,
        has_card_input: true,
        external_form_action: true,
        is_https: false,
      }),
    });
    assert.equal(authRes.status, 200);
    const authJson = await authRes.json();
    assert.equal(authJson.bridge_status, "ok");
    assert.equal(authJson.feature_contract_version, "shadow-feature-contract-v1");
    for (const k of ["url-model-v1.0.0", "website-content-model-v1.1.0", "website-content-model-v1.2.0"]) {
      assert.equal(authJson.predictions[k].status, "executed");
      assert.equal(authJson.predictions[k].production_active, false);
    }
  } finally {
    proc.kill("SIGTERM");
  }
});
