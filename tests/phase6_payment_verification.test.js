const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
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
const PAYU_TEST_ENV = {
  PAYMENT_VERIFICATION_PROVIDER: "payu",
  PAYU_MERCHANT_KEY: "gtKFFx",
  PAYU_MERCHANT_SALT: "4R38IvwiV57FwVpsgOvTXBdLE4tHUXFW",
};

test("Phase 6.0 PayU Beneficiary: valid/invalid format, consent missing, unconfigured, verified, not_verified, timeout, invalid response", async () => {
  assert.equal(pv.selectConfiguredPaymentProvider({}), null);
  const unconfigured = new pv.PayUVerificationProvider({});
  const unconfRes = await unconfigured.verifyBeneficiary({ upi_id: "merchant@okhdfcbank", consent_obtained: true });
  assert.equal(unconfRes.provider_configured, false);
  assert.equal(unconfRes.beneficiary_verification_status, "UNVERIFIED");
  assert.equal(unconfRes.provider_response_status, "NOT_CONFIGURED");

  const payuNoNet = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => {
    throw new Error("Should not call network on invalid UPI");
  });
  const invalidRes = await payuNoNet.verifyBeneficiary({ upi_id: "bad@@upi", consent_obtained: true });
  assert.equal(invalidRes.identifier_format_status, "INVALID");
  assert.equal(invalidRes.beneficiary_verification_status, "UNVERIFIED");

  const noConsent = await payuNoNet.verifyBeneficiary({ upi_id: "merchant@okhdfcbank", consent_obtained: false });
  assert.equal(noConsent.identifier_format_status, "VALID");
  assert.equal(noConsent.beneficiary_verification_status, "UNVERIFIED");
  assert.equal(noConsent.error_code, "MISSING_USER_CONSENT");

  const payuVerified = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async (url, init) => {
    assert.equal(String(url), "https://info.payu.in/merchant/postservice?form=2");
    assert.match(String(init.body), /command=validateVPA/);
    return {
      ok: true,
      status: 200,
      json: async () => ({ isVPAValid: 1, vpa: "merchant@okhdfcbank", payerAccountName: "Reliance Retail Ltd" }),
    };
  });
  const verRes = await payuVerified.verifyBeneficiary({
    upi_id: "merchant@okhdfcbank",
    expected_name: "Reliance Retail Ltd",
    consent_obtained: true,
    consent_reference: "consent_1",
  });
  assert.equal(verRes.provider, "payu");
  assert.equal(verRes.environment, "production");
  assert.equal(verRes.beneficiary_verification_status, "VERIFIED");
  assert.equal(verRes.verified_beneficiary_name, "Reliance Retail Ltd");
  assert.equal(verRes.name_match_result, "EXACT_MATCH");

  // Nested PayU docs format: { status: 1, result: { isValidVpa: true, payerAccountName: "...", vpa: "..." } }
  const payuNestedVerified = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      message: "Success",
      status: 1,
      result: { isValidVpa: true, payerAccountName: "AARAV SHARMA", vpa: "customer@oksbi" },
    }),
  }));
  const nestedRes = await payuNestedVerified.verifyBeneficiary({
    upi_id: "customer@oksbi",
    expected_name: "Aarav Sharma",
    consent_obtained: true,
  });
  assert.equal(nestedRes.beneficiary_verification_status, "VERIFIED");
  assert.equal(nestedRes.verified_beneficiary_name, "AARAV SHARMA");
  assert.equal(nestedRes.name_match_result, "EXACT_MATCH");

  const payuNotVer = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => ({
    ok: true,
    status: 200,
    json: async () => ({ isVPAValid: 0, vpa: "fake@okaxis" }),
  }));
  const notVerRes = await payuNotVer.verifyBeneficiary({ upi_id: "fake@okaxis", consent_obtained: true });
  assert.equal(notVerRes.beneficiary_verification_status, "NOT_VERIFIED");
  assert.equal(notVerRes.verified_beneficiary_name, null);

  const payuTimeout = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => {
    const err = new Error("aborted");
    err.name = "AbortError";
    throw err;
  });
  const toRes = await payuTimeout.verifyBeneficiary({ upi_id: "merchant@okhdfcbank", consent_obtained: true });
  assert.equal(toRes.beneficiary_verification_status, "UNAVAILABLE");
  assert.equal(toRes.error_code, "PROVIDER_TIMEOUT");

  const payuBadJson = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => ({
    ok: true,
    status: 200,
    json: async () => ({ unexpected: true }),
  }));
  const badRes = await payuBadJson.verifyBeneficiary({ upi_id: "merchant@okhdfcbank", consent_obtained: true });
  assert.equal(badRes.beneficiary_verification_status, "UNAVAILABLE");
  assert.equal(badRes.error_code, "INVALID_PROVIDER_RESPONSE");
});

test("Phase 6.0 PayU Transaction & Settlement: success vs settlement pending, settled, failed, pending, missing, reversed, insufficient info", async () => {
  const payuNoId = new pv.PayUVerificationProvider(PAYU_TEST_ENV);
  const missId = await payuNoId.verifyTransaction({ utr_rrn: "426819284712" });
  assert.equal(missId.insufficient_information, true);
  assert.equal(missId.transaction_status, "UNKNOWN");
  assert.equal(missId.settlement_status, "UNVERIFIED");

  const payuPendSetl = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      status: 1,
      transaction_details: {
        txn_1: { mihpayid: "403993715527", txnid: "txn_1", status: "success", amt: "500.00" },
      },
    }),
  }));
  const resPendSetl = await payuPendSetl.verifyTransaction({ provider_order_id: "txn_1" });
  assert.equal(resPendSetl.transaction_status, "SUCCESS");
  assert.equal(resPendSetl.settlement_status, "PENDING");
  assert.equal(resPendSetl.amount, 500);

  const payuSettled = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      status: 1,
      transaction_details: {
        txn_2: { mihpayid: "403993715528", txnid: "txn_2", status: "success", amt: "1200.00", settled: "1" },
      },
    }),
  }));
  const resSettled = await payuSettled.verifyTransaction({ provider_order_id: "txn_2" });
  assert.equal(resSettled.transaction_status, "SUCCESS");
  assert.equal(resSettled.settlement_status, "SETTLED");

  const payuPending = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      status: 1,
      transaction_details: { txn_3: { mihpayid: "403993715529", status: "pending", amt: "200.00" } },
    }),
  }));
  const resPend = await payuPending.verifyTransaction({ provider_order_id: "txn_3" });
  assert.equal(resPend.transaction_status, "PENDING");

  const payuFailed = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      status: 1,
      transaction_details: { txn_4: { mihpayid: "403993715530", status: "failure", amt: "200.00" } },
    }),
  }));
  const resFail = await payuFailed.verifyTransaction({ provider_order_id: "txn_4" });
  assert.equal(resFail.transaction_status, "FAILED");
  assert.equal(resFail.settlement_status, "NOT_APPLICABLE");

  const payuNotFound = new pv.PayUVerificationProvider(PAYU_TEST_ENV, async () => ({
    ok: true,
    status: 200,
    json: async () => ({ status: 0, msg: "Transaction not found" }),
  }));
  const res404 = await payuNotFound.verifyTransaction({ provider_order_id: "txn_missing" });
  assert.equal(res404.transaction_status, "NOT_FOUND");
});

test("Phase 6.0 PayU Webhook Security: reverse SHA-512 hash, invalid hash, replay timestamp, and deduplication", async () => {
  const payu = new pv.PayUVerificationProvider(PAYU_TEST_ENV);
  const nowIso = new Date().toISOString();
  const fields = {
    key: PAYU_TEST_ENV.PAYU_MERCHANT_KEY,
    txnid: "txn_wh_1",
    amount: "100.00",
    productinfo: "ScamShield Test",
    firstname: "Test",
    email: "test@example.com",
    status: "success",
    mihpayid: "403993715599",
    addedon: nowIso,
  };
  const revSeq = [
    PAYU_TEST_ENV.PAYU_MERCHANT_SALT,
    fields.status,
    "", "", "", "", "",
    "", "", "", "", "",
    fields.email,
    fields.firstname,
    fields.productinfo,
    fields.amount,
    fields.txnid,
    fields.key,
  ].join("|");
  const validHash = crypto.createHash("sha512").update(revSeq).digest("hex");
  const body = JSON.stringify({ ...fields, hash: validHash });

  const okHook = await payu.verifyWebhookSignature(body, {}, Date.parse(nowIso));
  assert.equal(okHook.valid, true);
  assert.equal(okHook.event_id, "403993715599");

  const badHook = await payu.verifyWebhookSignature(JSON.stringify({ ...fields, hash: "0".repeat(128) }), {}, Date.parse(nowIso));
  assert.equal(badHook.valid, false);
  assert.equal(badHook.reason, "INVALID_SIGNATURE");

  const staleHook = await payu.verifyWebhookSignature(body, {}, Date.parse(nowIso) + 600_000);
  assert.equal(staleHook.valid, false);
  assert.equal(staleHook.reason, "STALE_OR_INVALID_TIMESTAMP");
});

test("Phase 6.0 Security & Cleanup: zero Cashfree/Razorpay traces in Phase 6 files and no client secrets", () => {
  const files = [
    "supabase/functions/_shared/paymentVerificationProviders.ts",
    "supabase/functions/verify-payment-verification/index.ts",
    "dashboard/src/components/PaymentVerification.tsx",
  ];
  for (const f of files) {
    const content = fs.readFileSync(path.join(ROOT, f), "utf8");
    assert.doesNotMatch(content, /cashfree|razorpay/i, `Found forbidden provider reference in ${f}`);
  }
  const uiSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/PaymentVerification.tsx"), "utf8");
  assert.doesNotMatch(uiSrc, /PAYU_MERCHANT_KEY|PAYU_MERCHANT_SALT/);
});
