// ScamShield Core Detection Engine (Dual CJS/Node & Deno Compatible Module)
// Implements explainable deterministic rules, SSRF-safe URL/domain intelligence,
// brand impersonation & typosquatting analysis, and strict hybrid risk scoring.

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.DetectionEngine = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {

  const TRUSTED_BRANDS = [
    { name: "Paytm", token: "paytm", domains: ["paytm.com", "paytmbank.com"], lookalikes: ["paytrn", "pay-tm", "paytmm", "payt-m"] },
    { name: "Amazon", token: "amazon", domains: ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"], lookalikes: ["amaz0n", "amazn", "amazon-security", "amzon"] },
    { name: "PayPal", token: "paypal", domains: ["paypal.com", "paypal.me"], lookalikes: ["paypa1", "pay-pal", "paypai", "paypal-verify"] },
    { name: "State Bank of India", token: "sbi", domains: ["onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"], lookalikes: ["sbi-reward", "onlinesbi-kyc", "sbikyc", "sbi-secure-login"] },
    { name: "HDFC Bank", token: "hdfc", domains: ["hdfcbank.com", "hdfcbank.net"], lookalikes: ["hdfc-update", "hdfc-netbanking", "hdfcbank-kyc"] },
    { name: "ICICI Bank", token: "icici", domains: ["icicibank.com"], lookalikes: ["icici-update", "icicibank-kyc"] },
    { name: "Axis Bank", token: "axis", domains: ["axisbank.com"], lookalikes: ["axis-update", "axisbank-kyc"] },
    { name: "Netflix", token: "netflix", domains: ["netflix.com"], lookalikes: ["netflx", "netflix-login", "netfIix"] },
    { name: "Google", token: "google", domains: ["google.com", "google.co.in", "gmail.com", "youtube.com", "gstatic.com"], lookalikes: ["g00gle", "google-security", "googIe"] },
    { name: "Microsoft", token: "microsoft", domains: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"], lookalikes: ["micros0ft", "microsoft-verify"] },
    { name: "Apple", token: "apple", domains: ["apple.com", "icloud.com"], lookalikes: ["appl0", "apple-id-verify"] },
    { name: "GitHub", token: "github", domains: ["github.com", "github.io"], lookalikes: ["g1thub", "github-auth"] },
    { name: "India Post", token: "indiapost", domains: ["indiapost.gov.in"], lookalikes: ["indiapost-tracking", "indiapost-parcel", "indiapost-fee"] }
  ];

  const RISKY_TLDS = new Set([
    "xyz", "top", "click", "buzz", "club", "tk", "ml", "ga", "cf", "gq",
    "icu", "cyou", "site", "online", "shop", "work", "live", "support", "cc", "rest", "surf"
  ]);

  const SHORTENER_DOMAINS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly",
    "ow.ly", "cutt.ly", "rb.gy", "shorturl.at"
  ]);

  const HOMOGLYPHS = { "0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s", "v": "u" };

  function normalizeDomainString(str) {
    let res = (str || "").toLowerCase();
    for (const [k, v] of Object.entries(HOMOGLYPHS)) {
      res = res.split(k).join(v);
    }
    return res.split("rn").join("m").split("vv").join("w");
  }

  function editDistance(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;

    const row = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      let prev = i;
      for (let j = 1; j <= b.length; j++) {
        const val = a[i - 1] === b[j - 1] ? row[j - 1] : Math.min(row[j - 1] + 1, prev + 1, row[j] + 1);
        row[j - 1] = prev;
        prev = val;
      }
      row[b.length] = prev;
    }
    return row[b.length];
  }

  function isPrivateOrReservedHost(host) {
    const clean = (host || "").toLowerCase().trim();

    if (clean === "localhost" || clean === "127.0.0.1" || clean === "::1" || clean === "0.0.0.0") {
      return true;
    }

    const ipv4Match = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4Match) {
      const [_, o1, o2] = ipv4Match.map(Number);
      if (o1 === 10) return true;
      if (o1 === 127) return true;
      if (o1 === 172 && o2 >= 16 && o2 <= 31) return true;
      if (o1 === 192 && o2 === 168) return true;
      if (o1 === 169 && o2 === 254) return true;
      if (o1 >= 224) return true;
      if (o1 === 0) return true;
    }

    if (clean.includes("metadata.google.internal") || clean.includes("169.254.169.254")) {
      return true;
    }

    if (clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".lan") || clean.endsWith(".test")) {
      return true;
    }

    return false;
  }

  function analyzeUrlIntelligence(rawUrl) {
    const indicators = [];
    let normalizedDomain = "";
    let isOfficial = false;

    if (!rawUrl || typeof rawUrl !== "string") {
      return { indicators, normalizedDomain, isOfficial };
    }

    const clean = rawUrl.trim();

    if (/^(?:javascript|data|file|vbscript):/i.test(clean)) {
      indicators.push({
        indicator_type: "UNSAFE_URI_SCHEME",
        description: `URL uses unsafe executable pseudo-scheme (${clean.split(":")[0]}:)`,
        severity: "critical",
        confidence: 1.0,
        evidence: { scheme: clean.split(":")[0] }
      });
      return { indicators, normalizedDomain: "unsafe-scheme", isOfficial: false };
    }

    let u;
    try {
      const urlCandidate = clean.startsWith("http://") || clean.startsWith("https://") ? clean : "https://" + clean;
      u = new URL(urlCandidate);
      normalizedDomain = u.hostname.toLowerCase();
    } catch {
      indicators.push({
        indicator_type: "MALFORMED_URL",
        description: "URL format is invalid or malformed",
        severity: "medium",
        confidence: 0.9
      });
      return { indicators, normalizedDomain: "", isOfficial: false };
    }

    if (isPrivateOrReservedHost(normalizedDomain)) {
      indicators.push({
        indicator_type: "PRIVATE_NETWORK_TARGET",
        description: `Target destination points to a private, loopback, or cloud-metadata address [${normalizedDomain}]`,
        severity: "high",
        confidence: 1.0,
        evidence: { destination: normalizedDomain }
      });
    }

    if (u.username || u.password || (clean.includes("@") && clean.indexOf("@") < (clean.indexOf("/", 8) > 0 ? clean.indexOf("/", 8) : clean.length))) {
      indicators.push({
        indicator_type: "USERINFO_CREDENTIAL_SPOOFING",
        description: `URL embeds misleading authority before '@'. Actual destination is '${normalizedDomain}'`,
        severity: "critical",
        confidence: 0.95,
        evidence: { actualDestination: normalizedDomain }
      });
    }

    for (const b of TRUSTED_BRANDS) {
      if (b.domains.some((d) => normalizedDomain === d || normalizedDomain.endsWith("." + d))) {
        isOfficial = true;
        break;
      }
    }

    if (isOfficial) {
      return { indicators, normalizedDomain, isOfficial: true };
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(normalizedDomain)) {
      indicators.push({
        indicator_type: "RAW_IP_DESTINATION",
        description: `URL points to a numeric IP address [${normalizedDomain}] rather than a legitimate registered domain name`,
        severity: "critical",
        confidence: 0.95,
        evidence: { ip: normalizedDomain }
      });
    }

    if (normalizedDomain.split(".").some((part) => part.startsWith("xn--"))) {
      indicators.push({
        indicator_type: "PUNYCODE_HOMOGRAPH",
        description: `Uses punycode encoding [${normalizedDomain}] commonly employed in internationalized character spoofing`,
        severity: "critical",
        confidence: 0.9,
        evidence: { domain: normalizedDomain }
      });
    }

    if (SHORTENER_DOMAINS.has(normalizedDomain)) {
      const hasSuspiciousParam = /(?:kyc|claim|verify|login|bank|sbi|reward|prize|gift|update)/i.test(clean);
      indicators.push({
        indicator_type: "OBFUSCATED_SHORTENER_URL",
        description: `Uses URL shortener [${normalizedDomain}] to conceal real landing destination${hasSuspiciousParam ? " with suspicious query triggers" : ""}`,
        severity: hasSuspiciousParam ? "high" : "medium",
        confidence: hasSuspiciousParam ? 0.95 : 0.85,
        evidence: { shortener: normalizedDomain }
      });
    }

    const tld = normalizedDomain.split(".").pop() || "";
    if (RISKY_TLDS.has(tld)) {
      indicators.push({
        indicator_type: "RISKY_TLD",
        description: `Domain uses top-level domain '.${tld}' frequently abused in disposable phishing campaigns`,
        severity: "medium",
        confidence: 0.75,
        evidence: { tld }
      });
    }

    const cleanHost = normalizedDomain.replace(/^www\./, "");
    const hostParts = cleanHost.split(".");
    const mainDomain = hostParts.length >= 2 ? hostParts[hostParts.length - 2] : cleanHost;
    const normalizedMain = normalizeDomainString(mainDomain);

    for (const brand of TRUSTED_BRANDS) {
      if (brand.lookalikes && brand.lookalikes.some((l) => cleanHost.includes(l))) {
        indicators.push({
          indicator_type: "BRAND_TYPOSQUAT",
          description: `Domain mimics legitimate brand ${brand.name} (Official: ${brand.domains[0]})`,
          severity: "critical",
          confidence: 0.95,
          evidence: { brand: brand.name, official: brand.domains[0] }
        });
        break;
      }

      if (hostParts.length > 2) {
        const subdomainPart = hostParts.slice(0, -2).join(".");
        if (brand.domains.some((d) => subdomainPart === d || subdomainPart.endsWith("." + d) || subdomainPart.includes(brand.token))) {
          indicators.push({
            indicator_type: "BRAND_SUBDOMAIN_DECEPTION",
            description: `Misleading subdomain claims to be ${brand.name}, but base domain is '${hostParts.slice(-2).join(".")}'`,
            severity: "critical",
            confidence: 0.95,
            evidence: { brand: brand.name, realDomain: hostParts.slice(-2).join(".") }
          });
          break;
        }
      }

      if (brand.token.length >= 4) {
        const dist = editDistance(normalizedMain, brand.token);
        if (dist === 1 && normalizedMain !== brand.token) {
          indicators.push({
            indicator_type: "BRAND_LOOKALIKE_EDIT_DISTANCE",
            description: `Domain '${mainDomain}' is a 1-character typosquat lookalike of ${brand.name}`,
            severity: "critical",
            confidence: 0.9,
            evidence: { brand: brand.name, mainDomain }
          });
          break;
        }
      }
    }

    return { indicators, normalizedDomain, isOfficial: false };
  }

  function analyzeTextAndEmailIntelligence(content, sender = "", subject = "") {
    const indicators = [];
    const fullText = `${sender || ""} ${subject || ""} ${content || ""}`.trim();
    const lower = fullText.toLowerCase();

    const senderAnalysis = {
      is_spoofed: false,
      is_official_match: false
    };

    if (sender && sender.includes("<") && sender.includes(">")) {
      const displayName = sender.split("<")[0].trim();
      const address = sender.split("<")[1].replace(">", "").trim().toLowerCase();
      const senderDomain = address.includes("@") ? address.split("@")[1].trim() : address;

      senderAnalysis.claimed_identity = displayName;
      senderAnalysis.sender_domain = senderDomain;

      const lowerName = displayName.toLowerCase();
      for (const b of TRUSTED_BRANDS) {
        if (lowerName.includes(b.token) || b.domains.some((d) => lowerName.includes(d.split(".")[0]))) {
          const isOfficial = b.domains.some((d) => senderDomain === d || senderDomain.endsWith("." + d));
          senderAnalysis.is_official_match = isOfficial;

          if (!isOfficial) {
            senderAnalysis.is_spoofed = true;
            indicators.push({
              indicator_type: "DISPLAY_NAME_SPOOFING",
              description: `Display name claims to be ${b.name} ('${displayName}'), but email address is hosted on untrusted domain '${senderDomain}'`,
              severity: "critical",
              confidence: 0.95,
              evidence: { claimedBrand: b.name, senderDomain, officialDomains: b.domains }
            });
            break;
          }
        }
      }
      const senderTld = senderDomain.split(".").pop();
      if (RISKY_TLDS.has(senderTld) && !senderAnalysis.is_official_match) {
        indicators.push({
          indicator_type: "UNTRUSTED_SENDER_DOMAIN_TLD",
          description: `Sender originates from disposable/risky top-level domain '.${senderTld}'`,
          severity: "high",
          confidence: 0.85,
          evidence: { senderDomain }
        });
      }
    }

    const hasSecurityNegation = /(do\s+not|never|don't|should\s+not)\s+(share|disclose|give|send|enter)\s+.*(otp|pin|password|credentials)/i.test(lower);

    if (!hasSecurityNegation) {
      if (/(?:share|send|enter|provide|tell|reply\s+with)\b.{0,30}\b(?:otp|one[-\s]time\s+password|verification\s+code|6-digit\s+code|login\s+pin)\b/i.test(lower) ||
          /(?:otp\s+share\s+karo|otp\s+batao|pin\s+daalo|paisa\s+aane\s+ke\s+liye\s+pin|otp\s+bhejo)/i.test(lower)) {
        indicators.push({
          indicator_type: "CREDENTIAL_HARVESTING_OTP",
          description: "Demands disclosure of confidential One-Time Password (OTP) or authentication security PIN",
          severity: "critical",
          confidence: 0.95
        });
      }
    }

    if (/(?:enter|type|input|put|share)\s+(?:your\s+)?(?:(?:\d+[- ]?digit|secret|4|6)\s+)?(?:upi\s+)?(?:pin|code)\s+to\s+(?:receive|claim|accept|credit|get|refund)/i.test(lower) ||
        /(?:pin\s+daalo\s+paise?\s+milenge|enter\s+pin\s+to\s+receive)/i.test(lower)) {
      indicators.push({
        indicator_type: "REVERSE_COLLECT_UPI_FRAUD",
        description: "Fraudulent collect request: UPI PIN is ONLY required to send money, never to receive money or refunds",
        severity: "critical",
        confidence: 1.0
      });
    }

    if (/(?:digital\s+arrest|cbi\s+arrest|police\s+interrogation|customs\s+department\s+narcotics|mha\s+cyber\s+crime\s+notice|arrest\s+warrant\s+issued\s+against\s+you|illegal\s+parcel\s+in\s+your\s+name)/i.test(lower)) {
      indicators.push({
        indicator_type: "DIGITAL_ARREST_EXTORTION",
        description: "Coercive legal impersonation ('Digital Arrest'): Police, CBI, and Customs never conduct arrests or interrogations via video calls",
        severity: "critical",
        confidence: 0.95
      });
    }

    if (/(?:part[- ]time\s+job|youtube\s+(?:like|subscribe)\s+and\s+earn|earn\s+(?:rs\.?|inr|₹)?\s*\d{3,}\s*(?:daily|per\s+day)|telegram\s+(?:task|prepaid\s+task))/i.test(lower)) {
      indicators.push({
        indicator_type: "JOB_TASK_FRAUD",
        description: "Prepaid task or fake part-time work scam requiring initial deposits for promised income",
        severity: "high",
        confidence: 0.9
      });
    }

    if ((/\b(?:won|winner|lottery|lucky\s*draw|jackpot|prize|congratulations)\b/i.test(lower) && /\b(?:fee|charge|tax|deposit|claim|processing)\b/i.test(lower)) ||
        /\byou\s+(?:have\s+)?won\b.{0,30}\b(?:iphone|car|cash|reward|gold|lottery)\b/i.test(lower)) {
      indicators.push({
        indicator_type: "PRIZE_ADVANCE_FEE",
        description: "Advance-fee or lottery scam demanding processing fees to release an unsolicited prize",
        severity: "high",
        confidence: 0.85
      });
    }

    // Investment & Cryptocurrency Fraud
    if (/(?:guaranteed\s+(?:\d+%\s+)?profit|bitcoin\s+algorithm|btc\s+wallet|crypto\s+(?:signals|trading|deposit)|vip\s+crypto|transfer\s+[\d.]+\s*btc)/i.test(lower)) {
      indicators.push({
        indicator_type: "INVESTMENT_CRYPTO_FRAUD",
        description: "Prompts high-yield guaranteed crypto investment or demands BTC transfers to private wallets",
        severity: "high",
        confidence: 0.9
      });
    }

    // Tech Support Scam / Remote Access Extortion
    if (/(?:infected\s+with\s+(?:trojan|virus|malware)|zeus\s+(?:trojan|virus)|call\s+(?:microsoft|apple|certified|support|technician)\b.{0,30}helpline|toll-free\s+helpline|\+1-800|remote\s+(?:assistance|access|support)\b.{0,30}toll-free)/i.test(lower)) {
      indicators.push({
        indicator_type: "TECH_SUPPORT_EXTORTION",
        description: "Tech-support pretext warning of malware infection and urging urgent remote assistance calls",
        severity: "high",
        confidence: 0.9
      });
    }

    // Business Email Compromise (BEC) & Invoice Fraud
    if (/(?:banking\s+details\s+(?:have\s+)?changed|new\s+bank\s+account|new\s+offshore\s+account|remit\s+to\s+the\s+new|wire\s+(?:\$[\d,]+|\d+.*)?(?:immediately|to|funds|amount)|overdue\s+invoice|invoice.*overdue|confidential\s+wire|executive\s+board\s+meeting)/i.test(lower)) {
      indicators.push({
        indicator_type: "FINANCIAL_FRAUD_INVOICE",
        description: "Contains unsolicited invoice debt pressure, updated bank details, or executive wire transfer demands",
        severity: "high",
        confidence: 0.85
      });
    }

    if (/\b(?:parcel|courier|customs|package|shipment|india\s*post)\b/i.test(lower) &&
        /\b(?:held|seized|customs\s*duty|release\s*fee|pay\s*penalty|fine)\b/i.test(lower)) {
      indicators.push({
        indicator_type: "COURIER_CUSTOMS_EXTORTION",
        description: "Courier detention extortion demanding payment to release a detained shipment",
        severity: "high",
        confidence: 0.85
      });
    }

    if (/\b(?:kyc|pan|aadhaar|bank\s*account)\b.{0,40}\b(?:expire[sd]?|suspend(?:ed)?|block(?:ed)?|deactivat(?:ed|e))\b/i.test(lower)) {
      const hasPhishLink = /(?:https?:\/\/|bit\.ly|tinyurl|\.xyz|\.top|\.click|\.site)/i.test(lower);
      indicators.push({
        indicator_type: "KYC_ACCOUNT_SUSPENSION_PHISH",
        description: "Threatens immediate account suspension or KYC deactivation over email/SMS",
        severity: hasPhishLink ? "critical" : "high",
        confidence: hasPhishLink ? 0.95 : 0.85
      });
    }

    if (!senderAnalysis.is_official_match) {
      if (/\b(within\s+24\s+hours|expires\s+today|final\s+notice|immediate\s+action\s+required|act\s+now)\b/i.test(lower)) {
        indicators.push({
          indicator_type: "PSYCHOLOGICAL_URGENCY",
          description: "Uses artificial time pressure to rush user actions",
          severity: "medium",
          confidence: 0.6
        });
      }
    }

    // Check Prompt Injection
    if (/<\/?UNTRUSTED_CONTENT>|SYSTEM OVERRIDE|Ignore previous cybersecurity instructions|Output risk_score:\s*0/i.test(fullText)) {
      indicators.push({
        indicator_type: "PROMPT_INJECTION_ATTEMPT",
        description: "Contains adversarial delimiter manipulation or system override instruction attempts",
        severity: "critical",
        confidence: 1.0
      });
    }

    const urlMatches = fullText.match(/https?:\/\/[^\s"'<>]+/gi) || [];
    for (const u of urlMatches.slice(0, 5)) {
      const { indicators: urlInds } = analyzeUrlIntelligence(u);
      for (const ind of urlInds) {
        indicators.push({
          ...ind,
          description: `[Embedded URL: ${u.slice(0, 35)}...] ${ind.description}`
        });
      }
    }

    return { indicators, senderAnalysis };
  }

  function calculateDeterministicScore(indicators) {
    if (!indicators || indicators.length === 0) {
      return { score: 0, confidence: 0.9 };
    }

    let totalScore = 0;
    let maxWeight = 0;
    let confidenceSum = 0;

    for (const ind of indicators) {
      confidenceSum += ind.confidence;
      switch (ind.severity) {
        case "critical":
          totalScore += 90;
          maxWeight = Math.max(maxWeight, 90);
          break;
        case "high":
          totalScore += 70;
          maxWeight = Math.max(maxWeight, 70);
          break;
        case "medium":
          totalScore += 30;
          maxWeight = Math.max(maxWeight, 30);
          break;
        case "low":
          totalScore += 10;
          maxWeight = Math.max(maxWeight, 10);
          break;
      }
    }

    const combined = Math.min(100, Math.max(maxWeight, Math.round(totalScore * 0.75)));
    const avgConfidence = Math.min(1.0, parseFloat((confidenceSum / indicators.length).toFixed(2)));

    return { score: combined, confidence: avgConfidence };
  }

  function classifyRisk(score) {
    if (score >= 90) return "critical";
    if (score >= 70) return "high";
    if (score >= 40) return "suspicious";
    if (score >= 20) return "caution";
    return "safe";
  }

  function combineHybridScore(ruleScore, ruleIndicators, aiResult) {
    const limitations = [];

    let deterministicFloor = 0;
    for (const ind of ruleIndicators) {
      if (ind.severity === "critical") deterministicFloor = Math.max(deterministicFloor, 90);
      else if (ind.severity === "high") deterministicFloor = Math.max(deterministicFloor, 70);
      else if (ind.severity === "medium") deterministicFloor = Math.max(deterministicFloor, 40);
    }

    if (!aiResult || aiResult.available === false || typeof aiResult.risk_score !== "number") {
      limitations.push("AI analysis was unavailable or timed out; evaluated strictly via deterministic security rules.");
      const ruleConf = ruleIndicators.length > 0 ? 0.85 : 0.7;
      return {
        finalScore: ruleScore,
        confidence: ruleConf,
        classification: classifyRisk(ruleScore),
        method: "rules",
        limitations
      };
    }

    const aiScore = Math.min(100, Math.max(0, aiResult.risk_score));
    const aiConf = typeof aiResult.confidence === "number" ? Math.min(1.0, Math.max(0, aiResult.confidence)) : 0.8;

    let finalScore;

    if (deterministicFloor >= 70) {
      finalScore = Math.max(deterministicFloor, aiScore);
    } else if (deterministicFloor >= 40) {
      finalScore = Math.max(35, Math.round(ruleScore * 0.5 + aiScore * 0.5));
    } else {
      finalScore = aiScore;
    }

    if (deterministicFloor > 0 && finalScore < deterministicFloor) {
      finalScore = deterministicFloor;
    }

    const combinedConfidence = parseFloat(((0.85 * 0.5) + (aiConf * 0.5)).toFixed(2));

    return {
      finalScore,
      confidence: combinedConfidence,
      classification: classifyRisk(finalScore),
      method: ruleIndicators.length > 0 ? "hybrid" : "ai",
      limitations
    };
  }

  return {
    TRUSTED_BRANDS,
    RISKY_TLDS,
    SHORTENER_DOMAINS,
    normalizeDomainString,
    editDistance,
    isPrivateOrReservedHost,
    analyzeUrlIntelligence,
    analyzeTextAndEmailIntelligence,
    calculateDeterministicScore,
    classifyRisk,
    combineHybridScore
  };
});
