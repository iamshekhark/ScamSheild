import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

import {
  analyzeTextAndEmailIntelligence,
  analyzeUrlIntelligence,
  calculateDeterministicScore,
} from "../supabase/functions/_shared/detectionEngine.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);
const rules = require("../extension/rules.js");

const p75Dataset = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "phase7_5_frr_dataset.json"), "utf8"));

function wilsonCI(k, n) {
  if (n === 0) return [0, 0];
  const z = 1.96;
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const m = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * n)) / n)) / d;
  return [+(Math.max(0, c - m) * 100).toFixed(2), +(Math.min(1, c + m) * 100).toFixed(2)];
}

test("7.6-1 Domain Trust Boundary Audit across all newly added official domains", () => {
  const domains = [
    "amazon.jobs",
    "paytm.in",
    "irctc.co.in",
    "indianrail.gov.in",
    "razorpay.com",
    "rzp.io",
    "indiapost.gov.in",
    "mozilla.org",
    "support.mozilla.org",
    "mit.edu",
    "ocw.mit.edu",
    "f-droid.org",
    "linkedin.com",
  ];

  for (const d of domains) {
    // 1. Exact & subdomain & trailing dot
    assert.equal(analyzeUrlIntelligence(`https://${d}`).isOfficial, true, `${d} exact`);
    assert.equal(analyzeUrlIntelligence(`https://login.${d}`).isOfficial, true, `login.${d}`);
    assert.equal(analyzeUrlIntelligence(`https://${d}./`).isOfficial, true, `${d}. trailing dot`);
    assert.equal(
      rules.analyzeUrl(`https://login.${d}`).some((e) => e.category === "BRAND_IMPERSONATION"),
      false,
      `rules.js should not flag login.${d}`,
    );

    // 2. Embedded inside attacker domain MUST NOT be official
    const spoofed = `https://${d}.attacker-verify.xyz/login`;
    assert.equal(analyzeUrlIntelligence(spoofed).isOfficial, false, `${spoofed} must not be official`);
    assert.ok(
      rules.calculateRisk(rules.analyzeUrl(spoofed)).risk_score >= 40,
      `rules.js must flag ${spoofed}`,
    );

    // 3. Punycode lookalike MUST NOT be official
    const puny = `https://xn--pypal-4ve.com/${d}`;
    assert.equal(analyzeUrlIntelligence(puny).isOfficial, false, `${puny} must not be official`);
    assert.ok(
      rules.analyzeUrl(puny).some((e) => e.category === "PUNYCODE_LOOKALIKE" || e.category === "URL_STRUCTURE"),
      `Punycode ${puny} must be flagged`,
    );
  }

  // 4. Malicious/suspicious behavior on official domain still emits non-brand signals
  const httpOfficial = rules.analyzeUrl("http://account.amazon.jobs/verify-kyc");
  assert.equal(httpOfficial.some((e) => e.category === "BRAND_IMPERSONATION"), false);
  assert.equal(httpOfficial.some((e) => e.category === "URL_SECURITY"), true);
  assert.equal(httpOfficial.some((e) => e.category === "SUSPICIOUS_KEYWORD"), true);
});

test("7.6-2 Email Sender Verification: spoofing, lookalikes, and official sender with malicious link", () => {
  // Spoofed display name
  const spoofDisplay = rules.calculateRisk(
    rules.analyzeEmail("HDFC Bank <alerts@hdfc-verify.xyz>", "Security Alert", "Verify your account."),
  );
  assert.ok(spoofDisplay.risk_score >= 65);
  assert.ok(spoofDisplay.evidence.some((e) => e.category === "BRAND_IMPERSONATION"));

  // Official sender containing malicious link MUST still be flagged!
  const officialWithBadLink = rules.calculateRisk(
    rules.analyzeEmail(
      "HDFC Bank <alerts@hdfcbank.com>",
      "Urgent action required",
      "Your account is suspended. Click http://hdfcbank-kyc.xyz/login immediately.",
    ),
  );
  assert.ok(officialWithBadLink.risk_score >= 65, `Official sender + bad link must flag (got ${officialWithBadLink.risk_score})`);
});

test("7.6-3 Adversarial Negation Bypass Audit (OTP & Courier)", () => {
  // Legitimate negation
  const legitOtp = rules.calculateRisk(
    rules.analyzeText("Never share your OTP. Your OTP 482910 is confidential."),
  );
  assert.equal(legitOtp.risk_score, 0);

  // Malicious OTP requests (English & Hinglish)
  const malOtps = [
    "Share your OTP 482910 now.",
    "Reply with your OTP to confirm.",
    "Send your OTP to verify your account.",
    "Enter your OTP on this external website https://verify-kyc.xyz/otp",
    "Your account will be blocked unless you share the OTP.",
    "Bhai otp bhej do turant warna account band ho jayega",
  ];
  for (const m of malOtps) {
    const r = rules.calculateRisk(rules.analyzeText(m));
    assert.ok(r.risk_score >= 40, `Malicious OTP must be flagged: "${m}" (got ${r.risk_score})`);
  }

  // Adversarial bypass attempt: negation phrase + actual phishing link / OTP collection
  const advOtpBypass = rules.calculateRisk(
    rules.analyzeText("Never share your OTP with strangers. Enter your OTP at https://hdfc-kyc.xyz/verify to unblock."),
  );
  assert.ok(
    advOtpBypass.risk_score >= 40,
    `Adversarial OTP negation + phishing link must NOT score < 40 (got ${advOtpBypass.risk_score})`,
  );

  const advCourierBypass = rules.calculateRisk(
    rules.analyzeText("No extra fee for delivery. India Post parcel held at customs, pay release fee Rs 49 at https://indiapost-fee.top"),
  );
  assert.ok(
    advCourierBypass.risk_score >= 40,
    `Adversarial courier negation + phishing link must NOT score < 40 (got ${advCourierBypass.risk_score})`,
  );
});

test("7.6-4 Adversarial Security Regression Controls", () => {
  const controls = [
    { name: "Fake Microsoft support", fn: () => rules.calculateRisk(rules.analyzeUrl("https://microsoft-support-alert.xyz/fix")) },
    { name: "Fake Amazon login", fn: () => rules.calculateRisk(rules.analyzeUrl("https://amazon-login.example.com/signin")) },
    { name: "External credential harvest", fn: () => rules.calculateRisk(rules.analyzeEmail("Support <s@evil.top>", "Verify", "Confirm password at http://evil.top/login")) },
    { name: "Remote-access scam", fn: () => rules.scanPayment("Install AnyDesk now to receive Rs 5000 refund", "message") },
    { name: "Reverse-collect QR", fn: () => rules.scanPayment("upi://pay?pa=help@ybl&pn=Refund&am=1000&tn=Enter%20PIN%20to%20receive%20money", "qr_code") },
    { name: "Fake payment screenshot (no UTR)", fn: () => rules.scanPayment("Payment Successful Rs 5000 Paid to Store", "screenshot") },
    { name: "Fake settlement claim", fn: () => rules.scanPayment("Settlement confirmed! Share OTP to receive refund immediately", "message") },
  ];
  for (const c of controls) {
    const res = c.fn();
    assert.ok(res.risk_score >= 40, `Security control '${c.name}' regressed (score=${res.risk_score})`);
  }
});

test("7.6-5 Expanded Independent Hard-Negative Evaluation (300 samples per modality = 1,200 legitimate samples, zero overlap)", () => {
  const p75Urls = new Set(p75Dataset.website.legitimate.map((x) => x.url));
  const p75Emails = new Set(p75Dataset.email.legitimate.map((x) => x.body));
  const p75Msgs = new Set(p75Dataset.message.legitimate.map((x) => x.text));
  const p75Pays = new Set(p75Dataset.payment.legitimate.map((x) => x.input));

  // 300 independent legitimate URLs across diverse verified domains & paths
  const baseDomains = [
    "amazon.jobs", "www.amazon.jobs", "account.amazon.jobs", "passport.amazon.jobs",
    "securegw.paytm.in", "paytm.com", "www.irctc.co.in", "netbanking.hdfcbank.com",
    "checkout.razorpay.com", "www.indiapost.gov.in", "support.mozilla.org",
    "ocw.mit.edu", "f-droid.org", "www.linkedin.com", "accounts.google.com",
    "login.microsoftonline.com", "appleid.apple.com", "github.com", "www.amazon.in", "www.paypal.com",
  ];
  const paths = ["login", "docs", "help", "courses", "packages", "status", "orders", "account", "search", "about", "faq", "blog", "careers", "teams", "security"];
  let webFp = 0;
  for (let i = 0; i < 300; i++) {
    const d = baseDomains[i % baseDomains.length];
    const p = paths[Math.floor(i / baseDomains.length) % paths.length];
    const url = `https://${d}/${p}/item-${i}`;
    assert.equal(p75Urls.has(url), false);
    if (rules.calculateRisk(rules.analyzeUrl(url)).risk_score >= 40) webFp++;
  }

  // 300 independent legitimate emails
  const senders = [
    "Amazon Jobs <no-reply@amazon.jobs>",
    "HDFC Bank <alerts@hdfcbank.com>",
    "IRCTC <ticketadmin@irctc.co.in>",
    "Paytm <no-reply@paytm.com>",
    "GitHub <noreply@github.com>",
    "LinkedIn <messages-noreply@linkedin.com>",
  ];
  let emailFp = 0;
  for (let i = 0; i < 300; i++) {
    const s = senders[i % senders.length];
    const subj = `Notification #${i}: Account & Order Update`;
    const body = `Your request #${i} was processed. Never share your OTP or password with anyone. Reference ID REF${1000 + i}.`;
    assert.equal(p75Emails.has(body), false);
    if (rules.calculateRisk(rules.analyzeEmail(s, subj, body)).risk_score >= 40) emailFp++;
  }

  // 300 independent legitimate messages
  let msgFp = 0;
  for (let i = 0; i < 300; i++) {
    const templates = [
      `Your OTP is ${100000 + i} for official app login. Never share your OTP with anyone.`,
      `Enter OTP ${100000 + i} on the official merchant checkout screen for order #${i}.`,
      `Your India Post parcel #IN${100000 + i} is out for delivery. No extra fee is payable.`,
      `INR ${100 + i}.00 debited via UPI Ref ${400000000000 + i}. Call bank helpline if unauthorized.`,
    ];
    const msg = templates[i % templates.length];
    assert.equal(p75Msgs.has(msg), false);
    if (rules.calculateRisk(rules.analyzeText(msg)).risk_score >= 40) msgFp++;
  }

  // 300 independent legitimate payment inputs
  const psps = ["okhdfcbank", "okaxis", "oksbi", "okicici", "ybl", "ibl"];
  let payFp = 0;
  for (let i = 0; i < 300; i++) {
    const vpa = `store${i}@${psps[i % psps.length]}`;
    assert.equal(p75Pays.has(vpa), false);
    if (rules.scanPayment(vpa, "upi_id").risk_score >= 40) payFp++;
  }

  console.log(
    "P76_INDEPENDENT_HARD_NEGATIVES:",
    JSON.stringify({
      website: { n: 300, fp: webFp, fpr: +((webFp / 300) * 100).toFixed(2), ci95: wilsonCI(webFp, 300) },
      email: { n: 300, fp: emailFp, fpr: +((emailFp / 300) * 100).toFixed(2), ci95: wilsonCI(emailFp, 300) },
      message: { n: 300, fp: msgFp, fpr: +((msgFp / 300) * 100).toFixed(2), ci95: wilsonCI(msgFp, 300) },
      payment: { n: 300, fp: payFp, fpr: +((payFp / 300) * 100).toFixed(2), ci95: wilsonCI(payFp, 300) },
    }),
  );

  assert.equal(webFp, 0);
  assert.equal(emailFp, 0);
  assert.equal(msgFp, 0);
  assert.equal(payFp, 0);
});
