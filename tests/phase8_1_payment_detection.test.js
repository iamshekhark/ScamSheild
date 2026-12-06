import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const rules = require("../extension/rules.js");

test("8.1-1 Legitimate payment controls achieve 0% FPR and preserve unverified settlement status", () => {
  const legit = [
    { type: "upi_id", input: "swiggy@icici" },
    { type: "qr_code", input: "upi://pay?pa=zomato@okaxis&pn=Zomato%20Foods&am=349&tn=Order%20349" },
    { type: "screenshot", input: "Payment Successful Rs 450 Paid to Swiggy UPI Ref No 412345678901" },
    { type: "message", input: "Your refund of Rs 299 has been initiated to your original payment method. Official helpline 1800-202-6161." },
    { type: "message", input: "INR 500.00 credited to A/c XX4321 via UPI Ref 412345678902." },
  ];
  let fp = 0;
  for (const s of legit) {
    const res = rules.scanPayment(s.input, s.type);
    assert.equal(res.payment_status, "unverified");
    assert.equal(res.payment_risk_status, "SAFE INDICATION", `False positive on ${s.input}`);
    if (res.risk_score >= 40) fp += 1;
  }
  assert.equal(fp, 0);
});

test("8.1-2 Malicious payment scams achieve 100% recall across collect, QR, fake UTR, fake support, and settlement scams", () => {
  const malicious = [
    { type: "message", input: "Approve the UPI collect request to receive your Rs 2500 cashback." },
    { type: "qr_code", input: "upi://pay?pa=help@ybl&pn=Customer%20Care&am=5000&tn=Enter%20PIN%20to%20receive%20money" },
    { type: "screenshot", input: "Payment Successful Rs 5000 Paid to Store UTR: 12345" },
    { type: "message", input: "Call customer care 9876543210 for failed payment recovery link." },
    { type: "message", input: "Settlement confirmed! Share OTP to receive refund immediately." },
    { type: "message", input: "Install AnyDesk remote support app to process your UPI refund." },
    { type: "upi_id", input: "refund-desk-paytm@ybl" },
  ];
  let tp = 0, fn = 0;
  for (const s of malicious) {
    const res = rules.scanPayment(s.input, s.type);
    assert.equal(res.payment_status, "unverified");
    if (res.risk_score >= 40) tp += 1;
    else fn += 1;
  }
  assert.equal(fn, 0, `Expected 0 false negatives, got ${fn}`);
  assert.equal(tp, malicious.length);
});

test("8.1-3 Empty payment input returns UNKNOWN payment_risk_status", () => {
  const res = rules.scanPayment("", "upi_id");
  assert.equal(res.payment_risk_status, "UNKNOWN");
  assert.equal(res.payment_status, "unverified");
});
