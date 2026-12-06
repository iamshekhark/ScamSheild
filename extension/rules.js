// ScamShield Core Offline Detection Engine
// Allows the browser extension to detect scams instantly without network overhead or backend dependency.

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.ScamEngine = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {

  const BRANDS = [
    { name: "Paytm", token: "paytm", domains: ["paytm.com", "paytm.in", "paytmbank.com", "paytmpayments.com"], lookalikes: ["paytrn", "pay-tm", "paytmm", "payt-m"] },
    { name: "Amazon", token: "amazon", domains: ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com", "amazon.jobs"], lookalikes: ["amaz0n", "amazn", "amazon-security", "amzon"] },
    { name: "PayPal", token: "paypal", domains: ["paypal.com", "paypal.me"], lookalikes: ["paypa1", "pay-pal", "paypai", "paypal-verify"] },
    { name: "SBI / State Bank", token: "sbi", domains: ["onlinesbi.sbi", "sbi.co.in", "sbi.bank.in", "sbi.co"], lookalikes: ["sbi-reward", "onlinesbi-kyc", "sbikyc", "sbi-secure-login"] },
    { name: "HDFC Bank", token: "hdfcbank", domains: ["hdfcbank.com", "hdfcbank.net", "hdfc.com"], lookalikes: ["hdfc-update", "hdfc-netbanking", "hdfcbank-kyc"] },
    { name: "Netflix", token: "netflix", domains: ["netflix.com"], lookalikes: ["netflx", "netflix-login", "netfIix"] },
    { name: "Google", token: "google", domains: ["google.com", "google.co.in", "gstatic.com", "googleapis.com", "youtube.com", "accounts.google.com"], lookalikes: ["g00gle", "google-security", "googIe"] },
    { name: "Microsoft", token: "microsoft", domains: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"], lookalikes: ["micros0ft", "microsoft-verify"] },
    { name: "GitHub", token: "github", domains: ["github.com", "github.io"], lookalikes: ["g1thub", "github-auth"] },
    { name: "Apple", token: "apple", domains: ["apple.com", "icloud.com"], lookalikes: ["appl0", "apple-id-verify"] },
    { name: "LinkedIn", token: "linkedin", domains: ["linkedin.com", "licdn.com"], lookalikes: ["1inkedin", "linkedln", "linkedin-verify"] },
    { name: "IRCTC", token: "irctc", domains: ["irctc.co.in", "indianrail.gov.in"], lookalikes: ["irctc-lucky", "irctc-refund"] },
    { name: "Razorpay", token: "razorpay", domains: ["razorpay.com", "rzp.io"], lookalikes: ["razorpay-refund", "raz0rpay"] },
    { name: "India Post", token: "indiapost", domains: ["indiapost.gov.in"], lookalikes: ["indiapost-fee", "indiapost-tracking", "indiapost-parcel"] },
    { name: "Mozilla", token: "mozilla", domains: ["mozilla.org", "support.mozilla.org"], lookalikes: ["moz1lla", "mozilla-support-fix"] },
    { name: "MIT", token: "mit", domains: ["mit.edu", "ocw.mit.edu"], lookalikes: [] },
    { name: "F-Droid", token: "fdroid", domains: ["f-droid.org"], lookalikes: ["f-dr0id"] }
  ];

  const VERIFIED_BRAND_REGISTRY = BRANDS.map((b) => ({
    brand: b.name,
    verified_domains: b.domains,
    verification_source: "official_domain_registry",
    verification_status: "verified"
  }));

  const VERIFIED_OAUTH_PROVIDERS = [
    { provider: "LinkedIn", domains: ["linkedin.com"], paths: ["/oauth/", "/uas/login"] },
    { provider: "Google", domains: ["accounts.google.com"], paths: ["/o/oauth2/", "/signin/oauth"] },
    { provider: "Apple", domains: ["appleid.apple.com"], paths: ["/auth/authorize"] },
    { provider: "Microsoft", domains: ["login.microsoftonline.com", "login.live.com"], paths: ["/oauth2/", "/authorize"] },
    { provider: "GitHub", domains: ["github.com"], paths: ["/login/oauth/"] }
  ];

  function normalizeHost(rawHost) {
    return String(rawHost || "").toLowerCase().trim().replace(/\.+$/, "");
  }

  function isOfficialHost(host, brand) {
    const clean = normalizeHost(host);
    if (!clean || !brand || !brand.domains) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean) || clean.includes(":")) return false;
    return brand.domains.some((d) => clean === d || clean.endsWith("." + d));
  }

  function isKnownOfficialHost(host) {
    const clean = normalizeHost(host);
    if (!clean) return false;
    return BRANDS.some((b) => isOfficialHost(clean, b));
  }

  function classifyOAuthRedirect(targetUrl) {
    try {
      const u = new URL(String(targetUrl || ""));
      const host = normalizeHost(u.hostname);
      const pathLower = u.pathname.toLowerCase();
      const hasOAuthParams = u.searchParams.has("client_id") || u.searchParams.has("redirect_uri") || u.searchParams.has("response_type");
      const matched = VERIFIED_OAUTH_PROVIDERS.find(
        (p) => p.domains.some((d) => host === d || host.endsWith("." + d)) && p.paths.some((px) => pathLower.includes(px))
      );
      if (matched && hasOAuthParams) {
        return { isVerifiedOAuth: true, provider: matched.provider, host };
      }
      return { isVerifiedOAuth: false, provider: null, host };
    } catch {
      return { isVerifiedOAuth: false, provider: null, host: "" };
    }
  }

  const RISKY_TLDS = new Set([
    "xyz", "top", "click", "buzz", "club", "tk", "ml", "ga", "cf", "gq",
    "icu", "cyou", "site", "online", "shop", "work", "live", "support", "ru"
  ]);

  const SUSPICIOUS_PATH_KEYWORDS = [
    "verify", "unblock", "suspended", "security-check", "update-kyc",
    "claim-reward", "lottery", "restore-access", "wallet-validation"
  ];

  const HOMOGLYPHS = { "0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s" };
  const norm = (s) => (s || "").replace(/[0135@$]/g, (c) => HOMOGLYPHS[c] || c).replace(/rn/g, "m").replace(/vv/g, "w");

  function editDistanceAtMost1(a, b) {
    if (a === b) return true;
    if (Math.abs(a.length - b.length) > 1) return false;
    let i = 0, j = 0, edits = 0;
    while (i < a.length && j < b.length) {
      if (a[i] === b[j]) { i++; j++; continue; }
      if (++edits > 1) return false;
      if (a.length > b.length) i++; else if (a.length < b.length) j++; else { i++; j++; }
    }
    return edits + (a.length - i) + (b.length - j) <= 1;
  }

  function analyzeUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string" || !rawUrl.trim()) {
      return [];
    }
    const cleanUrl = rawUrl.trim();
    const evidence = [];

    // 0. Non-HTTP / Dangerous execution schemes
    const lowerScheme = cleanUrl.toLowerCase();
    if (/^(?:javascript|data|file|vbscript):/i.test(lowerScheme)) {
      return [{
        category: "UNSAFE_SCHEME",
        severity: "HIGH",
        reason: `Suspicious execution scheme [${cleanUrl.split(":")[0]}]. Web links must use HTTP or HTTPS.`
      }];
    }

    let url;
    try {
      url = new URL(cleanUrl.startsWith("http://") || cleanUrl.startsWith("https://") ? cleanUrl : "https://" + cleanUrl);
    } catch {
      return [{ category: "URL_STRUCTURE", severity: "HIGH", reason: "Invalid or malformed URL syntax" }];
    }

    const host = normalizeHost(url.hostname);
    const full = url.href.toLowerCase();

    // 1. Userinfo credential spoofing (e.g., https://microsoft.com@evil.com)
    if (url.username || url.password || (cleanUrl.includes("@") && cleanUrl.indexOf("@") < (cleanUrl.indexOf("/", 8) > 0 ? cleanUrl.indexOf("/", 8) : cleanUrl.length))) {
      evidence.push({
        category: "USERINFO_SPOOFING",
        severity: "HIGH",
        reason: `URL contains deceptive userinfo credentials before '@'. The real destination is host [${host}].`
      });
    }

    // 2. Non-HTTPS
    if (url.protocol === "http:" && !["localhost", "127.0.0.1"].includes(host)) {
      evidence.push({
        category: "URL_SECURITY",
        severity: "MEDIUM",
        reason: "Connection is not secure (HTTP instead of HTTPS)"
      });
    }

    // 3. Raw IP address host
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      evidence.push({
        category: "SUSPICIOUS_IP_URL",
        severity: "HIGH",
        reason: `Link uses raw IP address host [${host}] instead of a registered domain`
      });
    }

    // 4. Punycode (internationalized lookalikes)
    const parts = host.split(".");
    if (parts.some((p) => p.startsWith("xn--"))) {
      evidence.push({
        category: "PUNYCODE_LOOKALIKE",
        severity: "HIGH",
        reason: "Domain uses Punycode (internationalized characters) frequently used to imitate known brands"
      });
    }

    // 5. Risky TLD
    const tld = parts[parts.length - 1];
    if (RISKY_TLDS.has(tld)) {
      evidence.push({
        category: "DOMAIN_STRUCTURE",
        severity: "LOW",
        reason: `Domain ends in '.${tld}', a top-level domain frequently associated with throwaway phishing sites`
      });
    }

    // 6. Known URL Shorteners
    const SHORTENER_HOSTS = new Set(["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "ow.ly", "buff.ly"]);
    if (SHORTENER_HOSTS.has(host) || (parts.length >= 2 && SHORTENER_HOSTS.has(parts.slice(-2).join(".")))) {
      evidence.push({
        category: "URL_SHORTENER",
        severity: "LOW",
        reason: `Destination hidden behind URL shortener [${host}]. Expand and inspect final destination before entering credentials.`
      });
    }

    // 7. Excessive subdomains or hyphens
    if (parts.length > 4) {
      evidence.push({
        category: "URL_STRUCTURE",
        severity: "MEDIUM",
        reason: `Excessive subdomain nesting (${parts.length} levels) often used to disguise actual destination`
      });
    }
    if ((host.match(/-/g) || []).length >= 3) {
      evidence.push({
        category: "URL_STRUCTURE",
        severity: "MEDIUM",
        reason: "Domain contains multiple hyphens mimicking legitimate service names"
      });
    }

    // 8. Lookalike Brand & Typosquatting Checks
    for (const b of BRANDS) {
      // If host is an official verified domain of this brand, never flag impersonation!
      if (isOfficialHost(host, b)) {
        continue;
      }

      // Official domain embedded inside deceptive subdomain (e.g. rzp.io.attacker-verify.xyz)
      if (parts.length > 2) {
        const subdomainPart = parts.slice(0, -2).join(".");
        const embeddedDomain = b.domains.find((d) => subdomainPart === d || subdomainPart.endsWith("." + d));
        if (embeddedDomain) {
          evidence.push({
            category: "BRAND_IMPERSONATION",
            severity: "HIGH",
            reason: `Official ${b.name} domain '${embeddedDomain}' appears inside deceptive subdomain on unofficial host [${host}]`
          });
          continue;
        }
      }

      // Explicit lookalike check
      for (const trick of b.lookalikes) {
        if (host.includes(trick)) {
          evidence.push({
            category: "BRAND_IMPERSONATION",
            severity: "HIGH",
            reason: `Potential brand impersonation: '${trick}' mimics ${b.name}`
          });
          break;
        }
      }

      // Typosquatting and Subdomain Brand Embedding
      for (const label of parts) {
        const normalized = norm(label);

        // Typosquat check (edit distance 1, e.g. paypa1, g00gle)
        if (b.token.length >= 4 && editDistanceAtMost1(normalized, b.token) && label !== b.token) {
          evidence.push({
            category: "BRAND_IMPERSONATION",
            severity: "CRITICAL",
            reason: `Domain label '${label}' is a deceptive typosquat/homoglyph mimicking ${b.name} (${b.domains[0]})`
          });
          break;
        }

        // Subdomain brand on an unofficial host (e.g. github.com.evil.ru or sbi-secure-login.xyz)
        if (label === b.token || (normalized.includes(b.token) && !isOfficialHost(host, b))) {
          const isRisky = RISKY_TLDS.has(tld) || parts.length > 2;
          evidence.push({
            category: "BRAND_IMPERSONATION",
            severity: isRisky ? "HIGH" : "MEDIUM",
            reason: `Brand '${b.name}' appears inside unofficial host [${host}]`
          });
          break;
        }
      }
    }

    // 9. Suspicious path keywords
    for (const kw of SUSPICIOUS_PATH_KEYWORDS) {
      if (url.pathname.toLowerCase().includes(kw)) {
        evidence.push({
          category: "SUSPICIOUS_KEYWORD",
          severity: "LOW",
          reason: `URL path contains urgency keyword '${kw}'`
        });
        break;
      }
    }

    return evidence;
  }

  function analyzeText(rawText, options = {}) {
    if (!rawText || typeof rawText !== "string" || !rawText.trim()) {
      return [];
    }
    const isWebpageContext = options && options.context === "webpage";
    const text = rawText.toLowerCase();
    const evidence = [];

    // Negation check: e.g. "do not share your otp", "never send your pin"
    const hasOtpNegation = /(do\s+not|never|don't)\s+(share|give|send|disclose)\s+.*(otp|code|pin)/i.test(text);

    // 1. OTP Request (English & Hinglish)
    if (!hasOtpNegation) {
      const hasSuspiciousLink = /https?:\/\/|bit\.ly|tinyurl|\.xyz|\.top|\.click|\.site/i.test(text);
      const otpPattern = (isWebpageContext || !hasSuspiciousLink)
        ? /(share|send|tell|reveal|reply\s+with)\b.{0,25}\b(otp|one[-\s]time\s+password|verification\s+code|6-digit\s+code)\b/i
        : /(share|send|tell|provide|enter|reveal|reply\s+with)\b.{0,25}\b(otp|one[-\s]time\s+password|verification\s+code|6-digit\s+code)\b/i;
      if (otpPattern.test(text)) {
        evidence.push({
          category: "OTP_REQUEST",
          severity: "HIGH",
          reason: "Requests your one-time password (OTP) or verification code"
        });
      }
      if (/(?:otp\s+batao|otp\s+share\s+karo|pin\s+daalo|paisa\s+aane\s+ke\s+liye\s+pin|paise\s+receive\s+karne\s+ke\s+liye\s+pin|otp\s+bhej\s*(?:do|dena|de)|bhai\s+otp|otp\s+dedo|otp\s+de\s*do|otp\s+bhejo)/i.test(text) ||
          /\b(?:bhej|bata|de)\s*(?:do|dena)\b.{0,15}\b(?:otp|pin|cvv)\b/i.test(text) ||
          /\b(?:pin|upi\s*pin)\b.{0,15}\b(?:daalo|dalo|dal\s*do|enter\s*karo)\b/i.test(text)) {
        evidence.push({
          category: "OTP_REQUEST",
          severity: "HIGH",
          reason: "Requests verification OTP or PIN in Hindi/Hinglish phrasing"
        });
      }
    }

    // 2. Digital Arrest / Fake Law Enforcement Pretext (CRITICAL)
    if (/(?:digital\s+arrest|cbi\s+arrest|police\s+interrogation|customs\s+department\s+narcotics|mha\s+cyber\s+crime\s+notice|arrest\s+warrant\s+issued\s+against\s+you|illegal\s+parcel\s+in\s+your\s+name)/i.test(text)) {
      evidence.push({
        category: "DIGITAL_ARREST_EXTORTION",
        severity: "CRITICAL",
        reason: "Coercive legal threat or 'Digital Arrest' scam: Police, CBI, or Customs never interrogate or arrest citizens over Skype/WhatsApp video calls"
      });
    }

    // 3. Job / Part-Time Task Scam (HIGH)
    if (/(?:part[- ]time\s+job|youtube\s+(?:like|subscribe)\s+and\s+earn|earn\s+(?:rs\.?|inr|₹)?\s*\d{3,}\s*(?:daily|per\s+day)|telegram\s+(?:task|prepaid\s+task))/i.test(text)) {
      evidence.push({
        category: "JOB_TASK_FRAUD",
        severity: "HIGH",
        reason: "Prepaid task or fake part-time job scheme: Attackers request deposits before releasing promised earnings"
      });
    }

    // 4. Prize / Advance-Fee / Lottery Scam (HIGH)
    const hasAdvanceFeeNegation =
      /\b(?:no|zero|without|never\s+(?:pay|send|share))\s+(?:advance\s+|processing\s+|convenience\s+)?(?:fee|fees|charges?|deposit|tax)\b/i.test(text) ||
      /\b(?:how\s+(?:lottery|advance[- ]fee)\s+scams?\s+work|fraudsters?\s+claim\s+you\s+won)\b/i.test(text);
    const hasContextualPrizeFee =
      /\b(?:won|winner|lottery|lucky\s*draw|jackpot|prize|congratulations)\b.{0,120}\b(?:pay|deposit|send|transfer|remit)\b.{0,60}\b(?:fee|fees|charges?|tax|processing|deposit)\b/i.test(text) ||
      /\b(?:pay|deposit|send|transfer|remit)\b.{0,60}\b(?:processing|registration|verification|release|advance)?\s*(?:fee|fees|charges?|tax|deposit)\b.{0,80}\b(?:to\s+(?:claim|release|unlock|receive)\b.{0,30}\b(?:prize|lottery|jackpot|reward|winnings|cashback|gift)|prize|lottery|jackpot|winnings)\b/i.test(text);

    if (!hasAdvanceFeeNegation && hasContextualPrizeFee) {
      evidence.push({
        category: "PRIZE_ADVANCE_FEE",
        severity: "HIGH",
        reason: "Advance-fee or lottery scheme asking for fee/charges to release a prize. Genuine lotteries never demand advance processing payments."
      });
    } else if (!hasAdvanceFeeNegation && /\byou\s+(?:have\s+)?won\b.{0,40}\b(?:iphone|car|cash|gift|reward|gold|lottery)\b/i.test(text)) {
      evidence.push({
        category: "PRIZE_ADVANCE_FEE",
        severity: "HIGH",
        reason: "Unexpected prize claim (iPhone, cash, reward) used as common phishing hook."
      });
    }

    // 5. Courier / Customs Parcel Extortion (HIGH) — guard against legitimate "no fee" / "released from customs" notices
    const hasCourierNegation = /\b(?:no\s+(?:extra\s+)?(?:fee|fees|charges?|customs\s*duty)|released\s+from\s+customs|cleared\s+customs)\b/i.test(text);
    if (!hasCourierNegation &&
        /\b(?:parcel|courier|customs|package|shipment|india\s*post)\b/i.test(text) &&
        /\b(?:fee|fine|pay|release|held|seized|customs\s*duty)\b/i.test(text)) {
      evidence.push({
        category: "COURIER_CUSTOMS",
        severity: "HIGH",
        reason: "Courier or customs parcel detention extortion demanding fees to release detained packages."
      });
    }

    // 6. KYC / PAN / Aadhaar Phishing
    const kycActionRegex = isWebpageContext
      ? /\b(?:kyc|pan|aadhaar|aadhar|bank\s*account)\b.{0,50}\b(?:expire[sd]?|suspend(?:ed)?|block(?:ed)?|deactivat(?:ed|e))\b/i
      : /\b(?:kyc|pan|aadhaar|aadhar|bank\s*account)\b.{0,50}\b(?:expire[sd]?|suspend(?:ed)?|block(?:ed)?|update|verify|deactivat(?:ed|e))\b/i;
    if (kycActionRegex.test(text)) {
      const hasLink = !isWebpageContext && /(?:https?:\/\/|bit\.ly|tinyurl|\.xyz|\.top|\.click|\.site)/i.test(text);
      evidence.push({
        category: "KYC_PHISHING",
        severity: hasLink ? "CRITICAL" : "HIGH",
        reason: "Threatens immediate KYC, PAN, or account deactivation. Banks never demand KYC updates via SMS/WhatsApp links."
      });
    }

    // 7. Urgency
    if (/\b(immediately|urgent|act\s+now|within\s+24\s+hours|expires\s+today|final\s+notice|instant\s+action)\b/i.test(text)) {
      evidence.push({
        category: "URGENCY",
        severity: isWebpageContext ? "LOW" : "MEDIUM",
        reason: "Uses high-pressure wording urging immediate action"
      });
    }

    // 8. Threat & Account Suspension
    if (/\b(account\s+suspended|blocked|deactivated|legal\s+action|police\s+complaint|court\s+order|card\s+blocked|frozen)\b/i.test(text)) {
      evidence.push({
        category: "THREAT",
        severity: isWebpageContext ? "LOW" : "MEDIUM",
        reason: "Employs intimidation or claims of account suspension/legal penalties"
      });
    }

    // 9. Financial / Credential bait (skip generic card/CVV labels on webpages; form-action & URL checks handle payment phishing)
    if (!isWebpageContext && /\b(debit\s+card\s+number|cvv|atm\s+pin|netbanking\s+password|verify\s+pan|update\s+kyc)\b/i.test(text)) {
      evidence.push({
        category: "CREDENTIAL_REQUEST",
        severity: "HIGH",
        reason: "Requests confidential banking credentials or KYC documentation"
      });
    }

    // 10. Embedded URLs (only for message/email text, not full webpage DOM text)
    if (!isWebpageContext) {
      const urlMatches = rawText.match(/(https?:\/\/[^\s]+|[a-zA-Z0-9-]+\.(?:com|in|org|net|xyz|top|site|online)\b[^\s]*)/gi) || [];
      for (const u of urlMatches.slice(0, 3)) {
        const uEv = analyzeUrl(u);
        for (const e of uEv) {
          evidence.push({
            category: e.category,
            severity: e.severity,
            reason: `[Link ${u}] ${e.reason}`
          });
        }
      }
    }

    // 11. UPI/Payment scam patterns in text messages
    // Reverse Collect Fraud: "Enter PIN to receive money / refund"
    if (/(?:enter|type|input|share|put|provide)\s+(?:your\s+)?(?:(?:\d+[- ]?digit|secret|4|6)\s+)?(?:upi\s+)?(?:pin|code|password)\s+to\s+(?:receive|claim|accept|credit|get|refund)/i.test(text) ||
        /(?:enter|type|input|put).*(?:pin|secret\s*code).*(?:receive|claim|get\s*refund|credit|accept)/i.test(text)) {
      evidence.push({
        category: "REVERSE_COLLECT_FRAUD",
        severity: "CRITICAL",
        reason: "Urges entering UPI PIN to receive money or refund. Entering a UPI PIN always debits your account — it never credits money."
      });
    }

    // Remote Access Tool coercion
    if (/\b(anydesk|teamviewer|rustdesk|quicksupport|airdroid|screenshare|screen\s*share)\b/i.test(text)) {
      evidence.push({
        category: "REMOTE_ACCESS_TOOL",
        severity: "CRITICAL",
        reason: "Coerces victim to install remote desktop software (e.g., AnyDesk/TeamViewer) to hijack banking credentials"
      });
    }

    // Electricity bill disconnection extortion
    if (/(?:electricity|power|bijli)(?:\s+\S+){0,4}\s+(?:will\s+be\s+)?(?:disconnected|cut|shut\s*off)|(?:electricity|power|bijli)\s+(?:bill\s+)?(?:will\s+be\s+)?(?:disconnected|cut|shut\s*off|disconnected\s+tonight)/i.test(text)) {
      evidence.push({
        category: "UTILITY_EXTORTION",
        severity: "HIGH",
        reason: "Uses immediate electricity disconnection threat to pressure urgent payment"
      });
    }

    return evidence;
  }

  function calculateRisk(evidence) {
    if (!evidence || evidence.length === 0) {
      return {
        risk_score: 0,
        risk_level: "SAFE",
        evidence: [],
        recommendations: [
          "No phishing or scam signals detected.",
          "Connection is secured and domain structure appears standard."
        ]
      };
    }

    // Deduplicate identical category+reason signals before scoring
    const seenEvidence = new Set();
    const uniqueEvidence = [];
    for (const e of evidence) {
      const key = `${e.category}::${e.reason}`;
      if (!seenEvidence.has(key)) {
        seenEvidence.add(key);
        uniqueEvidence.push(e);
      }
    }

    let score = 0;
    for (const e of uniqueEvidence) {
      if (e.severity === "CRITICAL") score += 85;
      else if (e.severity === "HIGH") score += 42;
      else if (e.severity === "MEDIUM") score += 20;
      else if (e.severity === "INFO") score += 0;
      else score += 8;
    }

    // Combination bonus
    if (evidence.length >= 3) score += 12;

    let risk_score = Math.min(100, Math.max(0, score));

    let risk_level = "SAFE";
    if (risk_score > 80) risk_level = "CRITICAL";
    else if (risk_score > 60) risk_level = "HIGH";
    else if (risk_score > 40) risk_level = "MEDIUM";
    else if (risk_score > 20) risk_level = "LOW";

    // Safety floor (H6): Ensure risk_level reflects the highest severity evidence
    // Rules cannot prove safety: any result with HIGH or CRITICAL evidence must never be SAFE.
    const ORDER = ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
    const FLOOR = {
      CRITICAL: "CRITICAL",
      HIGH: "HIGH",
      MEDIUM: "MEDIUM",
      LOW: "SAFE",
      INFO: "SAFE"
    };

    let highestSeverity = "SAFE";
    for (const e of evidence) {
      const mapped = FLOOR[e.severity] || "SAFE";
      if (ORDER.indexOf(mapped) > ORDER.indexOf(highestSeverity)) {
        highestSeverity = mapped;
      }
    }

    if (ORDER.indexOf(highestSeverity) > ORDER.indexOf(risk_level)) {
      risk_level = highestSeverity;
    }

    if (risk_level === "CRITICAL" && risk_score <= 80) {
      risk_score = 85;
    } else if (risk_level === "HIGH" && risk_score <= 60) {
      risk_score = 65;
    } else if (risk_level === "MEDIUM" && risk_score <= 40) {
      risk_score = 45;
    }

    let classification = "safe";
    if (risk_score >= 90 || risk_level === "CRITICAL") classification = "critical";
    else if (risk_score >= 70 || risk_level === "HIGH") classification = "high";
    else if (risk_score >= 40 || risk_level === "MEDIUM") classification = "suspicious";
    else if (risk_score >= 20 || risk_level === "LOW") classification = "caution";
    else classification = "safe";

    const recommendations = [];
    if (evidence.some((e) => e.category === "REVERSE_COLLECT_FRAUD")) {
      recommendations.push("CRITICAL: In UPI, receiving money or refunds NEVER requires entering your UPI PIN. Entering your PIN will debit your account.");
    }
    if (evidence.some((e) => e.category === "REMOTE_ACCESS_TOOL")) {
      recommendations.push("NEVER install AnyDesk, TeamViewer, QuickSupport, or share your screen. Fraudsters use this to steal bank OTPs and drain accounts.");
    }
    if (evidence.some((e) => e.category === "UTILITY_EXTORTION")) {
      recommendations.push("Electricity boards do not threaten same-day power cuts via personal SMS/WhatsApp. Check bill status on your official utility portal.");
    }
    if (evidence.some((e) => e.category === "OTP_REQUEST")) {
      recommendations.push("Never disclose your OTP, PIN, or login code to anyone, even if they claim to be customer support.");
    }
    if (evidence.some((e) => e.category.includes("URL") || e.category === "BRAND_IMPERSONATION")) {
      recommendations.push("Do not click or enter credentials on this link. Check the address bar carefully.");
    }
    if (evidence.some((e) => e.category === "URGENCY" || e.category === "THREAT")) {
      recommendations.push("Legitimate institutions give reasonable notice before suspending accounts. Contact them via official app or website.");
    }
    if (!recommendations.length) {
      recommendations.push("Verify sender identity through official customer care channels.");
    }

    const confidence = evidence.length > 0 ? (highestSeverity === "CRITICAL" ? 0.95 : 0.85) : 0.9;

    return {
      risk_score,
      risk_level,
      classification,
      confidence,
      evidence,
      recommendations
    };
  }

  function analyzeEmail(sender = "", subject = "", bodyText = "") {
    const evidence = [];
    const senderLower = sender.toLowerCase();
    const fullText = `${sender} ${subject} ${bodyText}`.toLowerCase();

    // 1. Sender Spoofing & Risky TLD
    const emailMatch = sender.match(/<([^>]+)>/) || sender.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    const address = emailMatch ? emailMatch[1].toLowerCase().trim() : sender.toLowerCase().trim();
    const senderTld = address.split(".").pop();

    if (RISKY_TLDS.has(senderTld)) {
      evidence.push({
        category: "SUSPICIOUS_DOMAIN",
        severity: "HIGH",
        reason: `Sender domain uses high-risk throwaway TLD [.${senderTld}]`
      });
    }

    if (sender.includes("<") && sender.includes(">")) {
      const displayName = sender.split("<")[0].trim().toLowerCase();

      for (const brand of BRANDS) {
        if (displayName.includes(brand.name.toLowerCase())) {
          const senderHost = address.includes("@") ? address.split("@")[1].trim() : address;
          if (!isOfficialHost(senderHost, brand)) {
            evidence.push({
              category: "BRAND_IMPERSONATION",
              severity: "HIGH",
              reason: `Display name claims to be ${brand.name} but email address [${address}] does not belong to verified domains (${brand.domains.join(", ")})`
            });
            break;
          }
        }
      }
    }

    const senderHost = address.includes("@") ? address.split("@")[1].trim() : "";
    const isOfficialSender = Boolean(senderHost && isKnownOfficialHost(senderHost));

    // Embedded link scanning first so urgency/OTP rules have full context
    const embeddedLinkEvidence = [];
    const urlMatches = fullText.match(/https?:\/\/[^\s]+/gi) || [];
    for (const u of urlMatches) {
      const linkEvidence = analyzeUrl(u);
      for (const e of linkEvidence) {
        embeddedLinkEvidence.push({
          category: e.category,
          severity: e.severity,
          reason: `[Embedded Link] ${e.reason}`
        });
      }
    }

    // 2. Urgent / Threatening Extortion (skip blanket HIGH urgency on verified official senders with clean links)
    if ((!isOfficialSender || embeddedLinkEvidence.length > 0) &&
        /\b(account\s+suspended|deactivated|blocked\s+today|terminate\s+access|urgent\s+action|legal\s+action|court\s+order)\b/i.test(fullText)) {
      evidence.push({
        category: "URGENCY",
        severity: "HIGH",
        reason: "Message warns of immediate account deactivation or legal penalties"
      });
    }

    // 3. Credential or OTP bait (respect OTP negation)
    const hasEmailOtpNegation = /(do\s+not|never|don't)\s+(share|give|send|disclose)\s+.*(otp|code|pin|password)/i.test(fullText);
    if (!hasEmailOtpNegation &&
        /\b(share\s+(?:your\s+)?otp|enter\s+otp|verify\s+kyc|confirm\s+password|update\s+security\s+pin)\b/i.test(fullText)) {
      evidence.push({
        category: "OTP_REQUEST",
        severity: "HIGH",
        reason: "Requests confidential OTP verification or security credentials"
      });
    }

    // 4. Overdue invoice or wire fraud
    if (/\b(invoice\s+(?:#?\d+\s+)?overdue|wire\s+transfer|remit\s+funds|bitcoin\s+wallet|gift\s+card)\b/i.test(fullText)) {
      evidence.push({
        category: "FINANCIAL_FRAUD",
        severity: "HIGH",
        reason: "Contains unexpected invoice debt demand or wire transfer request"
      });
    }

    for (const e of embeddedLinkEvidence) {
      evidence.push(e);
    }

    return evidence;
  }

  // ============================================================================
  // PAYMENT & UPI FRAUD ANALYZERS
  // ============================================================================

  const LEGIT_PSP_HANDLES = new Set([
    "okhdfcbank", "okaxis", "oksbi", "okicici", "paytm", "pthdfc", "ptaxis", "ptsbi", "ptyes",
    "ybl", "ibl", "axl", "apl", "rapl", "upi", "sbi", "icici", "hdfcbank", "axisbank",
    "postbank", "barodampay", "fbl", "federal", "airtel", "jupiteraxis",
    "aubank", "kotak", "indus", "idfcbank", "dlb", "yesbank", "rbl", "cnrb", "boi", "iob", "pnb"
  ]);

  const DEPRECATED_PSP_HANDLES = new Set(["pingpay"]);

  function evaluateUpiStates(rawVpa, evidence) {
    const vpa = String(rawVpa || "").trim().toLowerCase();
    const parts = vpa.split("@");
    const hasAt = parts.length === 2 && Boolean(parts[0]) && Boolean(parts[1]);
    const userOk = hasAt && /^[a-zA-Z0-9.\-_]{2,64}$/.test(parts[0]);
    const pspOk = hasAt && /^[a-zA-Z0-9.\-]{2,32}$/.test(parts[1]);
    const formatValid = hasAt && userOk && pspOk;
    const psp = hasAt ? parts[1] : "";
    const handleSupported = formatValid && LEGIT_PSP_HANDLES.has(psp);
    const handleStatus = !formatValid
      ? "invalid_syntax"
      : handleSupported
        ? "supported"
        : DEPRECATED_PSP_HANDLES.has(psp)
          ? "deprecated"
          : "unknown";
    const suspiciousPattern = !formatValid || (evidence || []).some((e) => e.severity === "HIGH" || e.severity === "CRITICAL");
    const states = [];
    if (formatValid) states.push("FORMAT_VALID");
    if (handleSupported) states.push("HANDLE_SUPPORTED");
    else if (formatValid) states.push("UNKNOWN");
    if (suspiciousPattern) states.push("SUSPICIOUS_PATTERN");
    return {
      verification_states: states,
      format_valid: formatValid,
      handle_supported: handleSupported,
      handle_status: handleStatus,
      provider_lookup_available: false,
      recipient_verified: false,
      reputation_signal_available: false,
      suspicious_pattern: suspiciousPattern
    };
  }

  const PAYMENT_BRANDS = ["paytm", "phonepe", "gpay", "googlepay", "sbi", "hdfc", "icici", "axis", "amazonpay", "bhim"];

  function analyzeUpi(rawVpa) {
    const evidence = [];
    const vpa = (rawVpa || "").trim().toLowerCase();

    if (!vpa || !vpa.includes("@")) {
      return [{
        category: "UPI_SYNTAX",
        severity: "HIGH",
        reason: "Invalid UPI identifier syntax. Standard format is username@bank (e.g., merchant@okhdfcbank)"
      }];
    }

    const parts = vpa.split("@");
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      return [{
        category: "UPI_SYNTAX",
        severity: "HIGH",
        reason: "Malformed UPI ID structure. Cannot contain multiple @ symbols or empty handles"
      }];
    }

    const [handle, psp] = parts;

    // 1. Deceptive Brand Impersonation in handle
    for (const b of PAYMENT_BRANDS) {
      if (handle.includes(b)) {
        if (/\b(refund|support|care|help|desk|nodal|kyc|verify|verification|claim|reward|official)\b/i.test(handle) ||
            handle.includes("-refund") || handle.includes("care") || handle.includes("support")) {
          evidence.push({
            category: "BRAND_IMPERSONATION",
            severity: "CRITICAL",
            reason: `UPI handle [${vpa}] impersonates an official ${b.toUpperCase()} customer service or refund desk`
          });
          break;
        }
      }
    }

    // 2. Generic financial scam lures in handle
    if (/\b(cashback|lottery|winner|jackpot|freebonus|electricity-bill|billdesk-support)\b/i.test(handle)) {
      evidence.push({
        category: "DECEPTIVE_PAYEE_HANDLE",
        severity: "HIGH",
        reason: `UPI handle [${handle}] contains financial lure or utility pretext keywords`
      });
    }

    // 3. Suspicious domain-like PSP
    if (psp.includes(".") && !psp.startsWith("ok") && !psp.endsWith("bank")) {
      evidence.push({
        category: "SUSPICIOUS_PSP_DOMAIN",
        severity: "HIGH",
        reason: `UPI PSP handle [@${psp}] contains unexpected top-level domain structure`
      });
    }

    return evidence;
  }

  function analyzeQrCode(qrContent) {
    const evidence = [];
    const raw = (qrContent || "").trim();

    if (raw.startsWith("upi://pay") || raw.includes("upi://pay?")) {
      let params;
      try {
        const queryIdx = raw.indexOf("?");
        const queryStr = queryIdx !== -1 ? raw.slice(queryIdx + 1) : raw;
        params = new URLSearchParams(queryStr);
      } catch {
        return [{ category: "MALFORMED_QR", severity: "HIGH", reason: "QR code contains unparseable UPI URI" }];
      }

      const pa = params.get("pa") || "";
      const pn = params.get("pn") || "";
      const am = params.get("am") || "";
      const tn = params.get("tn") || "";

      // CRITICAL FRAUD CHECK: Reverse collect request ("Enter PIN to receive money / claim refund")
      const combinedText = `${tn} ${pn}`.toLowerCase();
      if (/(?:enter|type|input|share|put|provide)\s+(?:your\s+)?(?:(?:\d+[- ]?digit|secret|4|6)\s+)?(?:upi\s+)?(?:pin|code|password)\s+to\s+(?:receive|claim|accept|credit|get|refund)/i.test(combinedText) ||
          /(?:enter|type|input|put).*(?:pin|secret\s*code).*(?:receive|claim|get\s*refund|credit|accept)/i.test(combinedText)) {
        evidence.push({
          category: "REVERSE_COLLECT_FRAUD",
          severity: "CRITICAL",
          reason: "CRITICAL ALERT: QR note instructs entering a UPI PIN to receive money. In UPI architecture, entering your PIN ALWAYS debits funds from your bank account!"
        });
      }

      // Name vs VPA Mismatch: Payee claims official corporate identity but VPA is personal
      // Checks for numeric-looking personal VPAs OR any non-merchant VPA when pn is a support/refund claim
      if (pn && /(?:support|customer\s*care|refund|official|helpdesk|cashback)/i.test(pn)) {
        const isPersonalVpa = /\d{4,}/.test(pa) || (!pa.includes("merchant") && !pa.includes("corp") && !pa.includes("store") && !pa.includes("shop"));
        if (isPersonalVpa) {
          evidence.push({
            category: "PAYEE_MISMATCH",
            severity: "HIGH",
            reason: `Payee name claims to be "${pn}" but UPI VPA [${pa}] does not match a registered merchant or corporate identifier`
          });
        }
      }

      // Generic QR fraud: "scan to receive" or "scan QR to get money" is a known deception vector
      if (/(?:scan|scan\s+this)\s+(?:qr|code|this)\s+to\s+(?:receive|get|claim|accept)/i.test(combinedText) ||
          /(?:receive\s+money|get\s+paid|claim\s+reward)\s+(?:by\s+)?scanning/i.test(combinedText)) {
        evidence.push({
          category: "REVERSE_COLLECT_FRAUD",
          severity: "HIGH",
          reason: "QR code instructs scanning 'to receive money'. Scanning a UPI QR code and paying authorizes a debit, not a credit."
        });
      }

      // Analyze the embedded VPA
      if (pa) {
        const vpaEvidence = analyzeUpi(pa);
        for (const e of vpaEvidence) {
          evidence.push({
            category: e.category,
            severity: e.severity,
            reason: `[QR Payee VPA] ${e.reason}`
          });
        }
      }
    } else if (raw.startsWith("http://") || raw.startsWith("https://")) {
      // QR contains web payment link
      const urlEvidence = analyzeUrl(raw);
      for (const e of urlEvidence) {
        evidence.push({
          category: e.category,
          severity: e.severity,
          reason: `[QR Payment Link] ${e.reason}`
        });
      }
    } else {
      // Analyze as payment message text
      const msgEvidence = analyzePaymentMessage(raw);
      for (const e of msgEvidence) {
        evidence.push(e);
      }
    }

    return evidence;
  }

  function analyzePaymentMessage(message) {
    const evidence = [];
    const text = (message || "").toLowerCase();

    // 1. Electricity bill disconnection extortion
    if (/(?:electricity|power|bijli)(?:\s+\S+){0,4}\s+(?:will\s+be\s+)?(?:disconnected|cut|shut\s*off)|(?:electricity|power|bijli)\s+(?:bill\s+)?(?:will\s+be\s+)?(?:disconnected|cut|shut\s*off|disconnected\s+tonight)/i.test(text)) {
      evidence.push({
        category: "UTILITY_EXTORTION",
        severity: "HIGH",
        reason: "Uses immediate electricity disconnection threat to pressure urgent payment"
      });
    }

    // 2. Remote Access Trojan / Screen Sharing trap
    if (/\b(anydesk|teamviewer|rustdesk|quicksupport|airdroid|screenshare|screen\s*share)\b/i.test(text)) {
      evidence.push({
        category: "REMOTE_ACCESS_TOOL",
        severity: "CRITICAL",
        reason: "Coerces victim to install remote desktop software (e.g., AnyDesk/TeamViewer) to hijack banking credentials"
      });
    }

    // 3. Reverse Collect / PIN or OTP entry deceit
    if (/(?:enter|type|share|input|put|provide)\s+(?:your\s+)?(?:(?:\d+[- ]?digit|secret|4|6)\s+)?(?:upi\s+)?(?:pin|otp|code|password)\s+to\s+(?:receive|claim|accept|credit|get\s+refund)/i.test(text) ||
        /(?:enter|type|input|put|share).*(?:pin|otp|secret\s*code).*(?:receive|claim|get\s*refund|credit|accept)/i.test(text)) {
      evidence.push({
        category: "REVERSE_COLLECT_FRAUD",
        severity: "CRITICAL",
        reason: "Urges entering UPI PIN to receive money. PIN entry only authorizes money leaving your account!"
      });
    }

    // 4. Fake Refund or Cashback bait & Collect Request to Receive Money
    if (/(?:refund\s+(?:of\s+)?₹?\s*\d+|cashback\s+(?:of\s+)?₹?\s*\d+|lottery\s+winner|kbc\s+lucky\s+draw)/i.test(text) &&
        /(?:claim|transfer|scan|upi|deposit|processing\s+fee)/i.test(text)) {
      evidence.push({
        category: "ADVANCE_FEE_FRAUD",
        severity: "HIGH",
        reason: "Promises unverified lottery or refund reward in exchange for upfront fee or collect authorization"
      });
    }

    // 4b. Fake UPI Collect Request / Payment Reversal / Recovery Link
    if (/(?:approve|accept|confirm)\s+(?:the\s+)?(?:upi\s+)?collect\s+(?:request|notification)\s+to\s+(?:receive|get|claim|credit)/i.test(text) ||
        /(?:collect\s+request\s+for\s+(?:refund|cashback)|payment\s+reversal\s+link|failed\s+payment\s+recovery)/i.test(text)) {
      evidence.push({
        category: "REVERSE_COLLECT_FRAUD",
        severity: "CRITICAL",
        reason: "Collect-request scam: approving a UPI collect request ALWAYS debits your account and never credits a refund."
      });
    }

    // 4c. Fake Customer Support Phone Numbers paired with refund/KYC/payment recovery
    if (/(?:customer\s*care|helpline|support\s*(?:no|number|desk)|refund\s*desk)/i.test(text) &&
        /(?:\+91[\s-]?)?[6-9]\d{9}\b/.test(text) &&
        !(/\b1800[\s-]?\d{3,8}\b/.test(text))) {
      evidence.push({
        category: "FAKE_SUPPORT_NUMBER",
        severity: "HIGH",
        reason: "Lists a personal 10-digit mobile number as customer care/refund support (legitimate banks use official 1800 helplines or in-app support)."
      });
    }

    // 4d. Fake Settlement Claim combined with urgency or credential request
    if (/(?:settlement\s+(?:is\s+)?confirmed|bank\s+settled|payment\s+settled)/i.test(text) &&
        /(?:share|send|enter|otp|pin|immediately|urgent|http)/i.test(text)) {
      evidence.push({
        category: "FAKE_SETTLEMENT_CLAIM",
        severity: "HIGH",
        reason: "Claims bank settlement is confirmed while requesting OTP/PIN or urgent action; settlement cannot be verified from a message."
      });
    }

    // 5. Embedded UPI handles
    const upiMatches = text.match(/[\w.\-_]{2,60}@[\w.\-_]{2,40}/g) || [];
    for (const upi of upiMatches) {
      const upiEvidence = analyzeUpi(upi);
      for (const e of upiEvidence) {
        evidence.push({
          category: e.category,
          severity: e.severity,
          reason: `[Mentioned UPI] ${e.reason}`
        });
      }
    }

    // 6. Embedded URLs
    const urlMatches = text.match(/https?:\/\/[^\s]+/gi) || [];
    for (const u of urlMatches) {
      const linkEvidence = analyzeUrl(u);
      for (const e of linkEvidence) {
        evidence.push({
          category: e.category,
          severity: e.severity,
          reason: `[Embedded Payment Link] ${e.reason}`
        });
      }
    }

    return evidence;
  }

  function analyzePaymentScreenshot(extractedText) {
    const evidence = [];
    const text = (extractedText || "").toLowerCase();

    // Unverified status reminder for all screenshots
    evidence.push({
      category: "STATUS_DISCLAIMER",
      severity: "INFO",
      reason: "Payment status not independently verified. Screenshots and UTR numbers alone do not guarantee bank settlement."
    });

    if (/(?:payment\s+successful|sent\s+successfully|paid\s+to|transfer\s+complete)/i.test(text)) {
      // Check for missing or malformed banking reference / UTR (standard NPCI UPI RRN is 12 digits)
      const hasRefLabel = /(?:upi\s*ref|utr|rrn|transaction\s*id|txn\s*id|ref\s*no)/i.test(text);
      const hasValid12DigitRef = /\b\d{12}\b/.test(text);
      if (!hasRefLabel || (!hasValid12DigitRef && /(?:utr|rrn|upi\s*ref)\s*[:=#-]?\s*(?:x+|0{6,}|\d{1,7}\b)/i.test(text))) {
        evidence.push({
          category: "SUSPICIOUS_PAYMENT_CONFIRMATION",
          severity: "MEDIUM",
          reason: "Screenshot claims payment success but lacks a valid 12-digit UPI UTR / RRN banking reference"
        });
      }
    }

    // Check message heuristics in screenshot text
    const msgEvidence = analyzePaymentMessage(text);
    for (const e of msgEvidence) {
      evidence.push(e);
    }

    return evidence;
  }

  function getML() {
    if (typeof ScamML !== "undefined") return ScamML;
    if (typeof require === "function") {
      try {
        return require("./ml_inference");
      } catch {
        return null;
      }
    }
    return null;
  }

  function combineWithMl(task, content, ruleEvidence, options = {}) {
    const ruleRisk = calculateRisk(ruleEvidence);
    const ml = getML();

    if (options.mlModel) {
      if (!ml || !ml.registerModel(task, options.mlModel)) {
        return {
          ...ruleRisk,
          detection_method: "rules",
          ml_result: null
        };
      }
    }

    if (!ml || !ml.isModelLoaded(task)) {
      return {
        ...ruleRisk,
        detection_method: "rules",
        ml_result: null
      };
    }

    let mlInput = content;
    if (task === "url" && typeof content === "string") {
      try {
        const parsedForMl = new URL(content.startsWith("http") ? content : "http://" + content);
        // Strip arbitrary OAuth/query/hash parameters from char_wb URL ML input so query tokens do not drown out the domain
        mlInput = `${parsedForMl.protocol}//${parsedForMl.hostname}${parsedForMl.pathname}`;
      } catch {
        mlInput = content;
      }
    }

    let mlResult = null;
    try {
      mlResult = ml.predict(task, mlInput, options);
    } catch (err) {
      console.warn(`[ScamEngine] ML prediction error for ${task}:`, err);
      return {
        ...ruleRisk,
        detection_method: "rules",
        ml_result: null
      };
    }

    if (!mlResult || !mlResult.available) {
      return {
        ...ruleRisk,
        detection_method: "rules",
        ml_result: mlResult
      };
    }

    const isGatePassed = mlResult.is_production_ready === true;

    // Keep unvalidated ML models (is_production_ready !== true) strictly in shadow mode:
    // even when allowExperimental is enabled, attach ml_result diagnostics without mutating risk_score or risk_level.
    if (!isGatePassed) {
      return {
        ...ruleRisk,
        detection_method: options.allowExperimental === true ? "rules (ml shadow)" : "rules",
        model_confidence: mlResult.model_confidence ?? null,
        confidence_level: mlResult.confidence_level || "unavailable",
        predicted_class: mlResult.predicted_class || null,
        ml_result: {
          ...mlResult,
          shadow_only: true
        }
      };
    }

    const TASK_THREAT_CONFIG = {
      url: {
        threats: {
          phishing: { baseSeverity: "HIGH", highConfSeverity: "CRITICAL", defaultScore: 85 },
          malicious: { baseSeverity: "HIGH", highConfSeverity: "CRITICAL", defaultScore: 90 },
          suspicious: { baseSeverity: "MEDIUM", highConfSeverity: "MEDIUM", defaultScore: 60 }
        },
        legitimate: "legitimate"
      },
      text_email: {
        threats: {
          scam: { baseSeverity: "HIGH", highConfSeverity: "CRITICAL", defaultScore: 85 },
          phishing: { baseSeverity: "HIGH", highConfSeverity: "CRITICAL", defaultScore: 85 },
          spam: { baseSeverity: "LOW", highConfSeverity: "MEDIUM", defaultScore: 40 }
        },
        legitimate: "legitimate"
      },
      payment: {
        threats: {
          fraudulent: { baseSeverity: "HIGH", highConfSeverity: "CRITICAL", defaultScore: 85 },
          suspicious: { baseSeverity: "MEDIUM", highConfSeverity: "MEDIUM", defaultScore: 60 }
        },
        legitimate: "legitimate"
      }
    };

    const ORDER = ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
    const taskConfig = TASK_THREAT_CONFIG[task] || { threats: {}, legitimate: "legitimate" };
    const threatSpec = taskConfig.threats[mlResult.predicted_class];

    if (threatSpec) {
      // Authentic Brand Invariant: Known official brand domains with 0 rule evidence are protected against ML false positives
      if (task === "url") {
        try {
          const parsed = new URL(content.startsWith("http") ? content : "http://" + content);
          if (isKnownOfficialHost(parsed.hostname) && ruleEvidence.length === 0) {
            return {
              ...ruleRisk,
              detection_method: "rules (brand whitelist protected)",
              ml_result: {
                ...mlResult,
                suppressed: true,
                reason: "Official brand domain protected against statistical ML false positive"
              }
            };
          }
        } catch {
          // ignore url parse failure and proceed
        }
      }

      let severity = threatSpec.baseSeverity;
      if (mlResult.confidence >= 0.85) {
        severity = threatSpec.highConfSeverity;
      } else if (mlResult.confidence < 0.60) {
        severity = "LOW";
      }

      const coverage = typeof mlResult.feature_coverage === "number" ? mlResult.feature_coverage : 0;
      const coverageNote = coverage > 0 ? ` (${coverage} matched features)` : "";
      const displayConfPct = typeof mlResult.model_confidence === "number"
        ? Math.round(mlResult.model_confidence)
        : Math.round(mlResult.confidence * 100);

      const mlEvidenceItem = {
        category: "ML_CLASSIFICATION_ALERT",
        severity,
        source: "machine_learning",
        confidence: mlResult.confidence,
        reason: `Machine learning model flagged ${task} as [${mlResult.predicted_class}] with ${displayConfPct}% confidence.${coverageNote}`
      };

      const combinedEvidence = [...ruleEvidence, mlEvidenceItem];
      const combinedRisk = calculateRisk(combinedEvidence);

      // Severity floor invariant: ML must NEVER downgrade a HIGH or CRITICAL rule-based finding
      if (ORDER.indexOf(ruleRisk.risk_level) > ORDER.indexOf(combinedRisk.risk_level)) {
        combinedRisk.risk_level = ruleRisk.risk_level;
      }
      if (ruleRisk.risk_score > combinedRisk.risk_score) {
        combinedRisk.risk_score = ruleRisk.risk_score;
      }

      return {
        ...combinedRisk,
        detection_method: "hybrid (rules + ml)",
        model_confidence: mlResult.model_confidence ?? null,
        confidence_level: mlResult.confidence_level || "unavailable",
        predicted_class: mlResult.predicted_class || null,
        ml_result: mlResult
      };
    } else {
      // Predicted legitimate: Check if rules found a threat
      if (ruleRisk.risk_level === "HIGH" || ruleRisk.risk_level === "CRITICAL") {
        const mlAuditItem = {
          category: "ML_SUPERSEDED_BY_RULE",
          severity: "INFO",
          source: "machine_learning",
          confidence: mlResult.confidence,
          reason: `Machine learning model predicted [${mlResult.predicted_class}] (${mlResult.model_confidence ?? Math.round(mlResult.confidence * 100)}% confidence), but deterministic ${ruleRisk.risk_level} rule finding supersedes it.`
        };
        return {
          ...ruleRisk,
          evidence: [...ruleRisk.evidence, mlAuditItem],
          detection_method: "hybrid (rules + ml)",
          model_confidence: mlResult.model_confidence ?? null,
          confidence_level: mlResult.confidence_level || "unavailable",
          predicted_class: mlResult.predicted_class || null,
          ml_result: mlResult
        };
      }

      return {
        ...ruleRisk,
        detection_method: "hybrid (rules + ml)",
        model_confidence: mlResult.model_confidence ?? null,
        confidence_level: mlResult.confidence_level || "unavailable",
        predicted_class: mlResult.predicted_class || null,
        ml_result: mlResult
      };
    }
  }

  function scanPayment(content, inputType = "upi_id", options = {}) {
    if (!content || typeof content !== "string" || !content.trim()) {
      return {
        risk_score: 0,
        risk_level: "SAFE",
        payment_risk_status: "UNKNOWN",
        evidence: [],
        recommendations: ["No payment details provided."],
        input_type: inputType,
        normalized_payee: null,
        payment_domain: null,
        payment_status: "unverified",
        detection_method: "rules",
        ml_result: null
      };
    }

    const cleanContent = content.trim();
    let evidence = [];
    let normalizedPayee = null;
    let paymentDomain = null;

    if (inputType === "upi_id") {
      normalizedPayee = cleanContent.toLowerCase();
      evidence = analyzeUpi(cleanContent);
    } else if (inputType === "qr_code" || inputType === "qr") {
      evidence = analyzeQrCode(cleanContent);
      // Attempt to extract payee VPA
      const paMatch = cleanContent.match(/pa=([^&]+)/i);
      if (paMatch) normalizedPayee = decodeURIComponent(paMatch[1]);
    } else if (inputType === "payment_url") {
      evidence = analyzeUrl(cleanContent);
      try {
        const u = new URL(cleanContent.startsWith("http") ? cleanContent : "https://" + cleanContent);
        paymentDomain = u.hostname;
      } catch {
        paymentDomain = cleanContent;
      }
    } else if (inputType === "screenshot") {
      evidence = analyzePaymentScreenshot(cleanContent);
    } else {
      // message or utr
      evidence = analyzePaymentMessage(cleanContent);
    }

    const hybridResult = combineWithMl("payment", cleanContent, evidence, options);
    const upiMeta = (inputType === "upi_id" || ((inputType === "qr_code" || inputType === "qr") && normalizedPayee))
      ? evaluateUpiStates(normalizedPayee || cleanContent, evidence)
      : null;

    const paymentRiskStatus =
      hybridResult.risk_level === "CRITICAL" || hybridResult.risk_score >= 80
        ? "CRITICAL"
        : hybridResult.risk_level === "HIGH" || hybridResult.risk_score >= 60
        ? "HIGH RISK"
        : hybridResult.risk_level === "MEDIUM" || hybridResult.risk_score >= 40
        ? "SUSPICIOUS"
        : "SAFE INDICATION";

    return {
      ...hybridResult,
      ...(upiMeta || {}),
      payment_risk_status: paymentRiskStatus,
      input_type: inputType,
      normalized_payee: normalizedPayee,
      payment_domain: paymentDomain,
      payment_status: "unverified"
    };
  }

  function scanEmail(sender = "", subject = "", body = "", options = {}) {
    const safeSender = (sender && typeof sender === "string") ? sender.trim() : "";
    const safeSubject = (subject && typeof subject === "string") ? subject.trim() : "";
    const safeBody = (body && typeof body === "string") ? body.trim() : "";
    if (!safeSender && !safeSubject && !safeBody) {
      return {
        risk_score: 0,
        risk_level: "SAFE",
        evidence: [],
        recommendations: ["No email content provided."],
        detection_method: "rules",
        ml_result: null
      };
    }
    const combinedEmailText = `${safeSubject} ${safeBody}`.trim();
    const evidence = analyzeEmail(safeSender, safeSubject, safeBody);
    return combineWithMl("text_email", combinedEmailText, evidence, options);
  }

  return {
    analyzeUrl,
    analyzeText,
    analyzeEmail,
    analyzeUpi,
    analyzeQrCode,
    analyzePaymentMessage,
    analyzePaymentScreenshot,
    calculateRisk,
    combineWithMl,
    getML,
    VERIFIED_BRAND_REGISTRY,
    VERIFIED_OAUTH_PROVIDERS,
    isOfficialHost,
    classifyOAuthRedirect,
    scanUrl: (url, options = {}) => combineWithMl("url", url, analyzeUrl(url), options),
    scanText: (text, options = {}) => {
      const evidence = analyzeText(text, options);
      // Enforce strict model-task separation: never invoke text_email ML model on webpage DOM text
      if (options && options.context === "webpage") {
        return {
          ...calculateRisk(evidence),
          detection_method: "rules",
          ml_result: null
        };
      }
      return combineWithMl("text_email", text, evidence, options);
    },
    scanEmail,
    scanPayment
  };
});
