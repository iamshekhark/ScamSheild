import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const INSPECT_FN_PATH = path.join(ROOT, "supabase", "functions", "inspect-website", "index.ts");

function getRegistrableDomain(hostname) {
  const parts = hostname.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  const twoPart = new Set(["co.in", "co.uk", "org.in", "gov.in", "net.in", "bank.in", "com.au", "co.jp"]);
  const lastTwo = parts.slice(-2).join(".");
  if (twoPart.has(lastTwo) && parts.length >= 3) return parts.slice(-3).join(".");
  return lastTwo;
}

function extractExecutableLinksSim(html, finalUrl) {
  const host = new URL(finalUrl).hostname.toLowerCase();
  const site = getRegistrableDomain(host);
  const executableLinks = [];
  const seen = new Set();
  for (const tag of html.matchAll(/<a\b([^>]*)>/gi)) {
    const attrs = tag[1] || "";
    const hrefMatch = attrs.match(/\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i);
    const rawHref = (hrefMatch?.[1] || hrefMatch?.[2] || hrefMatch?.[3] || "").trim();
    if (!rawHref) continue;
    const downloadAttrMatch = attrs.match(/\bdownload(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/i);
    const downloadName = (downloadAttrMatch?.[1] || downloadAttrMatch?.[2] || downloadAttrMatch?.[3] || "").trim();
    try {
      const linkUrl = new URL(rawHref, finalUrl);
      if (linkUrl.protocol !== "http:" && linkUrl.protocol !== "https:") continue;
      const pathExtMatch = linkUrl.pathname.match(/\.(exe|apk|msi|bat|scr)$/i);
      const downloadExtMatch = downloadAttrMatch ? downloadName.match(/\.(exe|apk|msi|bat|scr)$/i) : null;
      const extMatch = pathExtMatch || downloadExtMatch;
      if (!extMatch) continue;
      const norm = linkUrl.toString();
      if (seen.has(norm)) continue;
      seen.add(norm);
      const linkHost = linkUrl.hostname.toLowerCase();
      executableLinks.push({
        url: norm,
        extension: extMatch[1].toLowerCase(),
        host: linkHost,
        isExternal: getRegistrableDomain(linkHost) !== site,
      });
    } catch {
      // ignore malformed href
    }
  }
  return executableLinks;
}

function calculateScoreSim(indicators) {
  let total = 0;
  let maxW = 0;
  const dedup = new Map();
  for (const i of indicators) dedup.set(i.indicator_type, i);
  for (const i of dedup.values()) {
    const w = i.severity === "critical" ? 90 : i.severity === "high" ? 70 : i.severity === "medium" ? 30 : 10;
    total += w;
    maxW = Math.max(maxW, w);
  }
  return dedup.size === 0 ? 0 : Math.min(100, Math.max(maxW, Math.round(total * 0.75)));
}

function mapScoreToVerdict(score) {
  if (score >= 85) return "CRITICAL RISK";
  if (score >= 65) return "HIGH RISK";
  if (score >= 40) return "SUSPICIOUS";
  if (score >= 20) return "LOW RISK";
  return "SAFE SIGNALS DETECTED";
}

function evaluateFixtureSim({
  html,
  finalUrl = "https://site.example/",
  bodyText = "This is a complete static HTML page with sufficient readable text for static analysis. ".repeat(4),
  pageLower = "",
  urlIndicators = [],
  threatIntelStatus = "checked_no_match",
  completenessState = "complete",
  staticHtmlComplete = true,
}) {
  const isHttps = finalUrl.startsWith("https://");
  const links = extractExecutableLinksSim(html, finalUrl);
  const indicators = [...urlIndicators];
  if (threatIntelStatus === "matched_threat") {
    indicators.unshift({ indicator_type: "KNOWN_THREAT_INTEL", severity: "critical", confidence: 1.0 });
  }

  let executableFinding = null;
  if (links.length > 0) {
    const hasSocialEng =
      /(?:device\s+(?:is\s+)?infected|critical\s+(?:security\s+)?update|trojan|virus|enable\s+unknown\s+sources|install\s+.*\bapk\b\s+immediately|fake\s+bank|kyc\s+update)/i.test(
        pageLower
      );
    const externalHosts = Array.from(new Set(links.filter((l) => l.isExternal).map((l) => l.host)));
    const sampleLinks = links.slice(0, 3).map((l) => l.url).join(" | ");
    if (hasSocialEng || !isHttps || urlIndicators.length > 0 || threatIntelStatus === "matched_threat") {
      executableFinding = {
        what: "SUSPICIOUS_EXECUTABLE_DOWNLOAD",
        severity: "high",
        confidence: 0.88,
        evidence: sampleLinks,
      };
    } else if (externalHosts.length > 0) {
      executableFinding = {
        what: "EXTERNAL_EXECUTABLE_DOWNLOAD_LINK",
        severity: "medium",
        confidence: 0.78,
        evidence: sampleLinks,
      };
    } else {
      executableFinding = {
        what: "EXECUTABLE_DOWNLOAD_LINK",
        severity: "medium",
        confidence: 0.7,
        evidence: sampleLinks,
      };
    }
    indicators.push({
      indicator_type: executableFinding.what,
      severity: executableFinding.severity,
      confidence: executableFinding.confidence,
    });
  }

  const riskScore = calculateScoreSim(indicators);
  let verdict = mapScoreToVerdict(riskScore);
  if (
    (completenessState !== "complete" || !staticHtmlComplete || threatIntelStatus === "unavailable" || threatIntelStatus === "not_checked") &&
    riskScore <= 20
  ) {
    verdict = "UNVERIFIED_INCOMPLETE";
  }
  return { links, executableFinding, indicators, riskScore, verdict };
}

test("Phase 10.19 (1 & 7): Benign HTML mentioning setup.exe in text and benign page with no executable link", () => {
  const plainMention = evaluateFixtureSim({
    html: "<html><body><p>Never run untrusted setup.exe files from unknown emails.</p></body></html>",
  });
  assert.equal(plainMention.links.length, 0);
  assert.equal(plainMention.executableFinding, null);
  assert.equal(plainMention.riskScore, 0);
  assert.equal(plainMention.verdict, "SAFE SIGNALS DETECTED");

  const clean = evaluateFixtureSim({ html: "<html><body><a href='/docs.pdf'>Docs</a></body></html>" });
  assert.equal(clean.links.length, 0);
  assert.equal(clean.riskScore, 0);
  assert.equal(clean.verdict, "SAFE SIGNALS DETECTED");
});

test("Phase 10.19 (2 & 3): Actual HTTPS .apk and .exe download links without coercion produce consistent LOW RISK (30), never SAFE or HIGH malware", () => {
  const apk = evaluateFixtureSim({
    html: '<html><body><a href="https://site.example/releases/app-release.apk">Download APK</a></body></html>',
  });
  assert.equal(apk.links.length, 1);
  assert.equal(apk.executableFinding.severity, "medium");
  assert.equal(apk.riskScore, 30);
  assert.equal(apk.verdict, "LOW RISK");

  const exe = evaluateFixtureSim({
    html: '<html><body><a href="/files/installer.exe" download>Download Installer</a></body></html>',
  });
  assert.equal(exe.links.length, 1);
  assert.equal(exe.executableFinding.severity, "medium");
  assert.equal(exe.riskScore, 30);
  assert.equal(exe.verdict, "LOW RISK");
});

test("Phase 10.19 (4-6): Executable link with fake AV coercion, external destination, and threat-intel match", () => {
  const fakeAv = evaluateFixtureSim({
    html: '<html><body><a href="https://site.example/fix.exe">Fix Now</a></body></html>',
    pageLower: "device is infected with trojan virus! install immediately",
  });
  assert.equal(fakeAv.executableFinding.severity, "high");
  assert.equal(fakeAv.riskScore, 70);
  assert.equal(fakeAv.verdict, "HIGH RISK");

  const extDest = evaluateFixtureSim({
    html: '<html><body><a href="https://cdn.otherdomain.example/movie-player.apk">Download</a></body></html>',
  });
  assert.equal(extDest.executableFinding.what, "EXTERNAL_EXECUTABLE_DOWNLOAD_LINK");
  assert.equal(extDest.executableFinding.severity, "medium");
  assert.equal(extDest.riskScore, 30);
  assert.equal(extDest.verdict, "LOW RISK");

  const threatMatch = evaluateFixtureSim({
    html: '<html><body><a href="https://site.example/app.exe">Get App</a></body></html>',
    threatIntelStatus: "matched_threat",
  });
  assert.equal(threatMatch.executableFinding.severity, "high");
  assert.equal(threatMatch.riskScore, 100);
  assert.equal(threatMatch.verdict, "CRITICAL RISK");
});

test("Phase 10.19 (8-12): Threat-intel no-match vs unavailable, incomplete HTML, multiple executable links, and finding/score consistency", () => {
  const noMatch = evaluateFixtureSim({ html: "<html><body><p>Clean</p></body></html>", threatIntelStatus: "checked_no_match" });
  assert.equal(noMatch.verdict, "SAFE SIGNALS DETECTED");

  const unavail = evaluateFixtureSim({ html: "<html><body><p>Clean</p></body></html>", threatIntelStatus: "unavailable" });
  assert.equal(unavail.verdict, "UNVERIFIED_INCOMPLETE");

  const incomplete = evaluateFixtureSim({
    html: "<html><body><p>Thin</p></body></html>",
    completenessState: "incomplete",
    staticHtmlComplete: false,
  });
  assert.equal(incomplete.verdict, "UNVERIFIED_INCOMPLETE");

  const multi = evaluateFixtureSim({
    html: '<html><body><a href="/a.exe">A</a><a href="/b.apk">B</a><a href="/a.exe">A dup</a></body></html>',
  });
  assert.equal(multi.links.length, 2, "Duplicate URLs must be deduplicated");
  assert.equal(multi.riskScore, 30);
  assert.notEqual(multi.verdict, "SAFE SIGNALS DETECTED");

  const fnSrc = fs.readFileSync(INSPECT_FN_PATH, "utf8");
  assert.ok(fnSrc.includes("executableFinding"), "Edge Function must use unified executableFinding");
  assert.ok(fnSrc.includes("threat_intel_status: threatIntelStatus"));
});
