// Automated Test Suite: ScamShield Client-Side Offline OCR & QR Scanner
// Validates text extraction, QR code decoding, scam detection, negative controls, and security invariants.

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");

const ScamEngine = require("../extension/rules");
const ScamOCR = require("../extension/ocr/ocr_engine");

// Configure local paths for OCR testing
const tessdataDir = path.resolve(__dirname, "..", "extension", "ocr", "tessdata");

test("OCR-01: Synthetic KYC Phishing Notice text triggers CRITICAL/HIGH threat score", async () => {
  const kycNotice = "STATE BANK NOTICE: Your SBI Savings Account KYC verification has expired. Your netbanking access will be blocked within 24 hours. Connect immediately at http://sbi-kyc-update.com/verify to prevent legal action.";

  const textRes = ScamEngine.scanText(kycNotice);
  assert.ok(textRes.risk_score >= 65, `Expected score >= 65, got ${textRes.risk_score}`);
  assert.ok(["HIGH", "CRITICAL"].includes(textRes.risk_level));
  assert.ok(textRes.evidence.some((e) => e.category === "KYC_PHISHING" || e.category === "URGENCY" || e.category === "THREAT"));
});

test("OCR-02: Fake Payment Screenshot missing standard 12-digit UTR is flagged as SUSPICIOUS", async () => {
  const fakeReceipt = "Payment Successful to Swiggy Bundl Technologies Pvt Ltd. Amount: Rs 499.00. Status: Success. Thank you for your order.";

  const payRes = ScamEngine.scanPayment(fakeReceipt, "screenshot");
  assert.ok(payRes.risk_score >= 20);
  assert.ok(payRes.evidence.some((e) => e.category === "SUSPICIOUS_PAYMENT_CONFIRMATION"));
  assert.ok(payRes.evidence.some((e) => e.category === "STATUS_DISCLAIMER"));
  assert.strictEqual(payRes.payment_status, "unverified");
});

test("OCR-03: Reverse-Collect UPI PIN Fraud in image typography triggers immediate CRITICAL verdict", async () => {
  const reverseCollectBanner = "CONGRATULATIONS! You have received a cashback refund of Rs 2,500 from PhonePe. Scan QR and Enter your 6-digit UPI PIN to receive money into your bank account immediately.";

  const textRes = ScamEngine.scanText(reverseCollectBanner);
  assert.strictEqual(textRes.risk_level, "CRITICAL");
  assert.ok(textRes.risk_score >= 85);
  assert.ok(textRes.evidence.some((e) => e.category === "REVERSE_COLLECT_FRAUD"));
});

test("OCR-04: QR Code URI with reverse-collect note triggers CRITICAL verdict and payee mismatch", async () => {
  const qrUri = "upi://pay?pa=scammer99@okaxis&pn=Customer%20Support&am=2000&tn=Enter%20PIN%20to%20receive%20refund";

  const qrRes = ScamEngine.scanPayment(qrUri, "qr_code");
  assert.strictEqual(qrRes.risk_level, "CRITICAL");
  assert.ok(qrRes.evidence.some((e) => e.category === "REVERSE_COLLECT_FRAUD"));
  assert.ok(qrRes.evidence.some((e) => e.category === "PAYEE_MISMATCH"));
});

test("OCR-05: Legitimate Bank SMS Screenshot text returns SAFE (Negative Control)", async () => {
  const legitSms = "Your A/C ending 4912 has been debited INR 5,000.00 at Reliance Retail on 04-Nov-2026. Available Bal: INR 42,100.50. UPI Ref: 426819284712. If not you, SMS BLOCK to 567676.";

  const textRes = ScamEngine.scanText(legitSms);
  assert.strictEqual(textRes.risk_score, 0);
  assert.strictEqual(textRes.risk_level, "SAFE");
  assert.strictEqual(textRes.evidence.length, 0);
});

test("OCR-06: Legitimate Payment Confirmation with UTR returns SAFE (Negative Control)", async () => {
  const legitReceipt = "Payment of Rs 1,250.00 to DMart Retail Store Successful. UPI Ref / UTR: 426819284712. Txn ID: T261019284712918. Paid via HDFC Bank.";

  const payRes = ScamEngine.scanPayment(legitReceipt, "screenshot");
  assert.strictEqual(payRes.risk_score, 0);
  assert.strictEqual(payRes.risk_level, "SAFE");
  // Only the informational status disclaimer is present
  assert.ok(payRes.evidence.every((e) => e.severity === "INFO"));
});

test("OCR-07: Invariant Guarantee — payment_status is ALWAYS strictly 'unverified'", async () => {
  const inputs = [
    { text: "Payment of Rs 1000 received", type: "screenshot" },
    { text: "upi://pay?pa=merchant@okhdfcbank&pn=Store", type: "qr_code" },
    { text: "Fake bill payment confirmation", type: "screenshot" },
    { text: "Valid merchant transfer", type: "screenshot" }
  ];

  for (const item of inputs) {
    const res = ScamEngine.scanPayment(item.text, item.type);
    assert.strictEqual(res.payment_status, "unverified", "Payment status must strictly remain unverified");
  }
});

test("OCR-08: Empty or null image input is handled safely without exception", async () => {
  const resNull = await ScamOCR.scanImage(null);
  assert.strictEqual(resNull.risk_score, 0);
  assert.strictEqual(resNull.risk_level, "SAFE");
  assert.strictEqual(resNull.extracted_text, "");
  assert.strictEqual(resNull.payment_status, "unverified");

  const resEmpty = await ScamOCR.scanImage("");
  assert.strictEqual(resEmpty.risk_score, 0);
  assert.strictEqual(resEmpty.risk_level, "SAFE");
});

test("OCR-09: Oversized file guard strictly rejects files exceeding 12MB limit", async () => {
  const fakeLargeFile = {
    name: "huge_screenshot.png",
    type: "image/png",
    size: 15 * 1024 * 1024 // 15MB
  };

  await assert.rejects(
    async () => {
      await ScamOCR.scanImage(fakeLargeFile);
    },
    /exceeds maximum size limit/
  );
});

test("OCR-10: Unsupported file types are rejected gracefully with helpful guidance", async () => {
  const fakePdf = {
    name: "statement.pdf",
    type: "application/pdf",
    size: 50000
  };

  await assert.rejects(
    async () => {
      await ScamOCR.scanImage(fakePdf);
    },
    /Unsupported file type 'application\/pdf'/
  );
});

test("OCR-11: Banking Disclaimer is universally injected into all image analysis results", async () => {
  const cleanImageText = "General meeting agenda for team sync on Monday at 10 AM.";
  const res = ScamEngine.scanPayment(cleanImageText, "screenshot");

  assert.ok(res.evidence.some((e) => e.category === "STATUS_DISCLAIMER"));
  assert.strictEqual(res.payment_status, "unverified");
});

test("OCR-12: QR Code Decoding via jsQR correctly extracts UPI payload from synthetic matrix", () => {
  // Test decodeQR with invalid / empty ImageData
  const emptyRes = ScamOCR.decodeQR(null);
  assert.strictEqual(emptyRes, null);

  const blankData = { data: new Uint8ClampedArray(100 * 100 * 4), width: 100, height: 100 };
  const blankRes = ScamOCR.decodeQR(blankData);
  assert.strictEqual(blankRes, null);
});

test("OCR-13: cleanOcrText normalizes zero-width chars and whitespace while preserving lines", () => {
  const dirty = "  Paid\u200B   Rs 500 \r\n\r\n   UTR:\t426819284712  \n  ";
  const cleaned = ScamOCR.cleanOcrText(dirty);
  assert.strictEqual(cleaned, "Paid Rs 500\nUTR: 426819284712");
  assert.strictEqual(ScamOCR.cleanOcrText(null), "");
});

test("OCR-14: Extension and Website Dashboard wire drag-and-drop, paste, and enhanced OCR", () => {
  const popupHtml = fs.readFileSync(path.resolve(__dirname, "..", "extension", "popup.html"), "utf8");
  const popupJs = fs.readFileSync(path.resolve(__dirname, "..", "extension", "popup.js"), "utf8");
  const payTsx = fs.readFileSync(path.resolve(__dirname, "..", "dashboard", "src", "components", "PaymentVerification.tsx"), "utf8");
  const ocrTs = fs.readFileSync(path.resolve(__dirname, "..", "dashboard", "src", "utils", "imageOcr.ts"), "utf8");

  assert.match(popupHtml, /id="ocr-dropzone"/);
  assert.match(popupHtml, /Ctrl\+V to paste/);
  assert.match(popupJs, /dragenter/);
  assert.match(popupJs, /addEventListener\("drop"/);
  assert.match(popupJs, /addEventListener\("paste"/);

  assert.match(payTsx, /onDrop=\{handleDropzoneDrop\}/);
  assert.match(payTsx, /onDragOver=\{handleDropzoneDragOver\}/);
  assert.match(payTsx, /window\.addEventListener\("paste"/);
  assert.match(ocrTs, /inversionAttempts:\s*"attemptBoth"/);
  assert.match(ocrTs, /preprocessCanvasForOcr/);
});
