const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ScamML = require("../extension/ml_inference.js");
const ScamEngine = require("../extension/rules.js");
const background = require("../extension/background.js");

const urlModel = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../extension/models/url_classifier.json"), "utf8"),
);

test("UiPath Regression (1-3): uipath.com, www.uipath.com, and account.uipath.com (including OAuth login URL) are not false-positived even with allowExperimental: true", () => {
  global.ScamML = ScamML;
  ScamML.registerModel("url", urlModel);

  const auth0LoginUrl =
    "https://account.uipath.com/u/login?state=hKFo2SBxV2h0c2Z6b2x6a2p2b2x6a2p2b2x6a2p2b2x6a2p2b2x6a2p2&client=7890abcdef123456&protocol=oauth2&audience=https%3A%2F%2Fcloud.uipath.com%2Fapi&redirect_uri=https%3A%2F%2Fcloud.uipath.com%2Fportal_%2Fcallback&scope=openid%20profile%20email%20offline_access&response_type=code&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";

  for (const url of [
    "https://uipath.com",
    "https://www.uipath.com",
    "https://account.uipath.com",
    auth0LoginUrl,
  ]) {
    const res = ScamEngine.scanUrl(url, { allowExperimental: true });
    assert.equal(res.risk_score, 0, `${url} should have risk_score 0`);
    assert.equal(res.risk_level, "SAFE", `${url} should be SAFE`);
    assert.equal(
      res.evidence.some((e) => e.category === "ML_CLASSIFICATION_ALERT"),
      false,
      `${url} must not receive ML_CLASSIFICATION_ALERT from unvalidated model`,
    );
    assert.equal(res.ml_result.shadow_only, true);
  }
});

test("UiPath Regression (4): Query-string stripping isolates char_wb ML input to scheme+host+path", () => {
  global.ScamML = ScamML;
  ScamML.registerModel("url", urlModel);

  const auth0LoginUrl =
    "https://account.uipath.com/u/login?state=hKFo2SBxV2h0c2Z6b2x6a2p2b2x6a2p2&redirect_uri=https%3A%2F%2Fcloud.uipath.com%2Fportal_%2Fcallback";
  const pathOnlyUrl = "https://account.uipath.com/u/login";

  const withQuery = ScamEngine.scanUrl(auth0LoginUrl, { allowExperimental: true });
  const withoutQuery = ScamEngine.scanUrl(pathOnlyUrl, { allowExperimental: true });

  assert.equal(withQuery.ml_result.feature_coverage, withoutQuery.ml_result.feature_coverage);
  assert.equal(withQuery.ml_result.predicted_class, withoutQuery.ml_result.predicted_class);
});

test("UiPath Regression (5): Known phishing fixture and lookalike signals remain detectable; uncorroborated ML-only CRITICAL is capped", () => {
  global.ScamML = ScamML;
  ScamML.registerModel("url", urlModel);

  const phishing = ScamEngine.scanUrl("http://sbi-reward-points-claim.xyz/update-kyc", { allowExperimental: true });
  assert.equal(phishing.risk_level, "CRITICAL");
  assert.ok(phishing.risk_score >= 85);

  const lookalikeWithVerify = ScamEngine.scanUrl("https://uipath-login.example/verify", { allowExperimental: true });
  assert.ok(lookalikeWithVerify.evidence.some((e) => e.category === "SUSPICIOUS_KEYWORD"));

  // Uncorroborated ML-only CRITICAL in mergeLayeredResults must be downgraded to MEDIUM and never block
  const mlOnlyMerged = background.mergeLayeredResults(
    {
      risk_score: 85,
      risk_level: "CRITICAL",
      evidence: [
        { category: "ML_CLASSIFICATION_ALERT", severity: "critical", reason: "ML flagged url as [phishing]" },
      ],
    },
    null,
    null,
    "https://account.uipath.com",
  );
  assert.equal(mlOnlyMerged.risk_level, "MEDIUM");
  assert.ok(mlOnlyMerged.risk_score <= 55);
  assert.equal(mlOnlyMerged.should_block, false);
});

test("UiPath Regression (6): Verified OAuth & legitimate domains pass; incomplete inspection never returns SAFE", () => {
  global.ScamML = ScamML;
  ScamML.registerModel("url", urlModel);

  for (const url of [
    "https://accounts.google.com/o/oauth2/v2/auth?client_id=123&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code",
    "https://www.amazon.in/",
    "https://github.com/login/oauth/authorize?client_id=abc",
  ]) {
    const res = ScamEngine.scanUrl(url, { allowExperimental: true });
    assert.equal(res.risk_score, 0);
    assert.equal(res.risk_level, "SAFE");
  }

  const badge = background.badgeForRisk("UNABLE_TO_VERIFY");
  assert.equal(badge.text, "?");
  assert.notEqual(badge.text, "SAFE");
});
