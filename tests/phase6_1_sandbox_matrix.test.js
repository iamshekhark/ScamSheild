const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

const ROOT = path.join(__dirname, "..");

function loadProviders() {
  const src = fs.readFileSync(path.join(ROOT, "supabase/functions/_shared/paymentVerificationProviders.ts"), "utf8");
  const { outputText } = ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  });
  const mod = { exports: {} };
  new Function("exports", "require", "module", outputText)(mod.exports, require, mod);
  return mod.exports;
}

const pv = loadProviders();
const PAYU_SANDBOX = {
  PAYMENT_VERIFICATION_PROVIDER: "payu",
  PAYU_MERCHANT_KEY: "gtKFFx",
  PAYU_MERCHANT_SALT: "4R38IvwiV57FwVpsgOvTXBdLE4tHUXFW",
  PAYU_ENV: "test",
};

test("Phase 6.1 E1-E4: PayU Test validateVPA contract (valid, invalid, name mismatch, missing consent)", async () => {
  const payuValid = new pv.PayUVerificationProvider(PAYU_SANDBOX, async (url) => {
    assert.equal(String(url), "https://info.payu.in/merchant/postservice?form=2");
    return {
      ok: true,
      status: 200,
      json: async () => ({ isVPAValid: 1, vpa: "test@upi", payerAccountName: "JOHN DOE" }),
    };
  });
  const r1 = await payuValid.verifyBeneficiary({ upi_id: "test@upi", expected_name: "John Doe", consent_obtained: true });
  assert.equal(r1.environment, "production");
  assert.equal(r1.beneficiary_verification_status, "VERIFIED");
  assert.equal(r1.verified_beneficiary_name, "JOHN DOE");
  assert.equal(r1.name_match_result, "EXACT_MATCH");
  assert.equal(typeof r1.response_time_ms, "number");

  const payuInvalid = new pv.PayUVerificationProvider(PAYU_SANDBOX, async () => ({
    ok: true,
    status: 200,
    json: async () => ({ isVPAValid: 0 }),
  }));
  const r2 = await payuInvalid.verifyBeneficiary({ upi_id: "invalid@upi", consent_obtained: true });
  assert.equal(r2.beneficiary_verification_status, "NOT_VERIFIED");

  const payuMismatch = new pv.PayUVerificationProvider(PAYU_SANDBOX, async () => ({
    ok: true,
    status: 200,
    json: async () => ({ isVPAValid: 1, payerAccountName: "OTHER PERSON" }),
  }));
  const r3 = await payuMismatch.verifyBeneficiary({ upi_id: "test@upi", expected_name: "SBI Support", consent_obtained: true });
  assert.equal(r3.name_match_result, "NO_MATCH");

  const r4 = await payuValid.verifyBeneficiary({ upi_id: "test@upi", consent_obtained: false });
  assert.equal(r4.beneficiary_verification_status, "UNVERIFIED");
  assert.equal(r4.error_code, "MISSING_USER_CONSENT");
});

test("Phase 6.1 E5-E14: PayU Test verify_payment, settlement, timeout, webhook, and unavailable states", async () => {
  const payu = new pv.PayUVerificationProvider(PAYU_SANDBOX, async (_url, init) => {
    const body = String(init.body || "");
    if (body.includes("var1=txn_pend_setl")) {
      return { ok: true, status: 200, json: async () => ({ status: 1, transaction_details: { txn_pend_setl: { mihpayid: "p1", status: "success", amt: "100" } } }) };
    }
    if (body.includes("var1=txn_settled")) {
      return { ok: true, status: 200, json: async () => ({ status: 1, transaction_details: { txn_settled: { mihpayid: "p2", status: "success", amt: "250", settled: "1" } } }) };
    }
    if (body.includes("var1=txn_pending")) {
      return { ok: true, status: 200, json: async () => ({ status: 1, transaction_details: { txn_pending: { mihpayid: "p3", status: "pending", amt: "100" } } }) };
    }
    if (body.includes("var1=txn_failed")) {
      return { ok: true, status: 200, json: async () => ({ status: 1, transaction_details: { txn_failed: { mihpayid: "p4", status: "failure", amt: "100" } } }) };
    }
    return { ok: true, status: 200, json: async () => ({ status: 0, msg: "No Transaction Found" }) };
  });

  const rPendSetl = await payu.verifyTransaction({ provider_order_id: "txn_pend_setl" });
  assert.equal(rPendSetl.environment, "production");
  assert.equal(rPendSetl.transaction_status, "SUCCESS");
  assert.equal(rPendSetl.settlement_status, "PENDING");

  const rSettled = await payu.verifyTransaction({ provider_order_id: "txn_settled" });
  assert.equal(rSettled.transaction_status, "SUCCESS");
  assert.equal(rSettled.settlement_status, "SETTLED");

  const rPend = await payu.verifyTransaction({ provider_order_id: "txn_pending" });
  assert.equal(rPend.transaction_status, "PENDING");

  const rFail = await payu.verifyTransaction({ provider_order_id: "txn_failed" });
  assert.equal(rFail.transaction_status, "FAILED");
  assert.equal(rFail.settlement_status, "NOT_APPLICABLE");

  const r404 = await payu.verifyTransaction({ provider_order_id: "txn_nonexistent" });
  assert.equal(r404.transaction_status, "NOT_FOUND");

  const rMissing = await payu.verifyTransaction({ utr_rrn: "426819284712" });
  assert.equal(rMissing.insufficient_information, true);

  const payuTo = new pv.PayUVerificationProvider(PAYU_SANDBOX, async () => {
    const e = new Error("aborted");
    e.name = "AbortError";
    throw e;
  });
  const rTo = await payuTo.verifyTransaction({ provider_order_id: "txn_1" });
  assert.equal(rTo.transaction_status, "UNAVAILABLE");
  assert.equal(rTo.error_code, "PROVIDER_TIMEOUT");

  const payuDown = new pv.PayUVerificationProvider(PAYU_SANDBOX, async () => ({ ok: false, status: 503 }));
  const rDown = await payuDown.verifyTransaction({ provider_order_id: "txn_1" });
  assert.equal(rDown.transaction_status, "UNAVAILABLE");
  assert.equal(rDown.error_code, "PAYU_HTTP_503");

  const badHook = await payu.verifyWebhookSignature(JSON.stringify({ status: "success", txnid: "t1", hash: "bad" }), {});
  assert.equal(badHook.valid, false);
});
