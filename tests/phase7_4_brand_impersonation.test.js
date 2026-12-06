import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

import {
  analyzeUrlIntelligence,
  classifyOAuthRedirect as classifyOAuthTs,
  VERIFIED_BRAND_REGISTRY,
} from "../supabase/functions/_shared/detectionEngine.ts";

const require = createRequire(import.meta.url);
const rules = require("../extension/rules.js");

test("7.4-1 Verified Brand Registry includes Amazon -> amazon.jobs with official_domain_registry provenance", () => {
  const amazonEntry = VERIFIED_BRAND_REGISTRY.find((b) => b.brand === "Amazon");
  assert.ok(amazonEntry);
  assert.ok(amazonEntry.verified_domains.includes("amazon.jobs"));
  assert.equal(amazonEntry.verification_source, "official_domain_registry");
  assert.equal(amazonEntry.verification_status, "verified");
});

test("7.4-2 Legitimate Amazon careers domains are not flagged with BRAND_IMPERSONATION (extension + backend)", () => {
  const legitUrls = [
    "https://amazon.jobs",
    "https://www.amazon.jobs",
    "https://account.amazon.jobs",
    "https://passport.amazon.jobs",
    "https://ACCOUNT.AMAZON.JOBS/login",
    "https://account.amazon.jobs./",
  ];

  for (const url of legitUrls) {
    const extEvidence = rules.analyzeUrl(url);
    const hasBrandImp = extEvidence.some((e) => e.category === "BRAND_IMPERSONATION");
    assert.equal(hasBrandImp, false, `Extension should not flag BRAND_IMPERSONATION for ${url}`);

    const extRisk = rules.calculateRisk(extEvidence);
    assert.equal(extRisk.risk_score, 0, `Extension score for ${url} should be 0`);

    const tsIntel = analyzeUrlIntelligence(url);
    assert.equal(tsIntel.isOfficial, true, `Backend should mark ${url} as official`);
    assert.equal(
      tsIntel.indicators.some((i) => i.indicator_type.startsWith("BRAND_")),
      false,
      `Backend should not emit BRAND_* indicator for ${url}`,
    );
  }
});

test("7.4-3 Suspicious Amazon lookalike and subdomain-spoof domains are STILL flagged", () => {
  const suspiciousUrls = [
    "https://amazon.jobs.example.com",
    "https://amazon-login.example.com",
    "https://amaz0n.jobs.example.com",
    "https://amazon-careers.example.org",
    "https://amazon.jobs.security-example.com",
  ];

  for (const url of suspiciousUrls) {
    const extEvidence = rules.analyzeUrl(url);
    const hasBrandImp = extEvidence.some((e) => e.category === "BRAND_IMPERSONATION");
    assert.equal(hasBrandImp, true, `Extension MUST flag BRAND_IMPERSONATION for ${url}`);

    const extRisk = rules.calculateRisk(extEvidence);
    assert.ok(extRisk.risk_score >= 40, `Extension score for ${url} must remain suspicious/high (got ${extRisk.risk_score})`);

    const tsIntel = analyzeUrlIntelligence(url);
    assert.equal(tsIntel.isOfficial, false, `Backend must NOT mark ${url} as official`);
    assert.equal(
      tsIntel.indicators.some((i) => i.indicator_type.startsWith("BRAND_")),
      true,
      `Backend MUST emit BRAND_* indicator for ${url}`,
    );
  }
});

test("7.4-4 Edge cases: IP hosts, Punycode, malformed URLs, path/query brand strings, and unrelated signals preserved", () => {
  // IP host must NOT be trusted
  const ipEvidence = rules.analyzeUrl("http://192.168.1.50/amazon.jobs");
  assert.ok(ipEvidence.some((e) => e.category === "SUSPICIOUS_IP_URL"));

  // Punycode lookalike
  const punyEvidence = rules.analyzeUrl("https://xn--amazn-1qa.jobs/");
  assert.ok(punyEvidence.some((e) => e.category === "PUNYCODE_LOOKALIKE"));
  assert.equal(analyzeUrlIntelligence("https://xn--amazn-1qa.jobs/").isOfficial, false);

  // Malformed URL
  const malformed = rules.analyzeUrl("https://[::invalid");
  assert.ok(malformed.some((e) => e.category === "URL_STRUCTURE"));

  // Unrelated domain with Amazon in path/query
  const pathBrand = analyzeUrlIntelligence("https://evil-portal.xyz/amazon/login?brand=amazon");
  assert.equal(pathBrand.isOfficial, false);
  assert.ok(pathBrand.indicators.some((i) => i.indicator_type === "RISKY_TLD"));

  // Legitimate subdomain with unrelated suspicious behavior (HTTP + suspicious keyword) preserves those signals!
  const mixedEvidence = rules.analyzeUrl("http://account.amazon.jobs/verify-kyc");
  assert.equal(mixedEvidence.some((e) => e.category === "BRAND_IMPERSONATION"), false);
  assert.equal(mixedEvidence.some((e) => e.category === "URL_SECURITY"), true);
  assert.equal(mixedEvidence.some((e) => e.category === "SUSPICIOUS_KEYWORD"), true);
});

test("7.4-5 OAuth redirect classification distinguishes verified identity providers from unverified redirects", () => {
  const linkedinOAuth =
    "https://www.linkedin.com/oauth/v2/authorization?response_type=code&client_id=abc&redirect_uri=https%3A%2F%2Faccount.amazon.jobs%2Fcb";
  const googleOAuth =
    "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=xyz&redirect_uri=https%3A%2F%2Faccount.amazon.jobs%2Fcb";
  const fakeOAuth =
    "https://evil-oauth.xyz/oauth/v2/authorization?response_type=code&client_id=abc";

  assert.equal(classifyOAuthTs(linkedinOAuth).isVerifiedOAuth, true);
  assert.equal(classifyOAuthTs(linkedinOAuth).provider, "LinkedIn");
  assert.equal(classifyOAuthTs(googleOAuth).isVerifiedOAuth, true);
  assert.equal(classifyOAuthTs(googleOAuth).provider, "Google");
  assert.equal(classifyOAuthTs(fakeOAuth).isVerifiedOAuth, false);

  assert.equal(rules.classifyOAuthRedirect(linkedinOAuth).isVerifiedOAuth, true);
  assert.equal(rules.classifyOAuthRedirect(fakeOAuth).isVerifiedOAuth, false);
});
