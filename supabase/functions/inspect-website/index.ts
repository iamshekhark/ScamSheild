// Supabase Edge Function: inspect-website
// SSRF-hardened live website inspection endpoint for ScamShield Website Safety Inspector.
// Reuses _shared/detectionEngine.ts, _shared/cors.ts, _shared/authHelper.ts, and _shared/geminiClient.ts.

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { corsFor, handleCors } from "../_shared/cors.ts";
import {
  analyzeTextAndEmailIntelligence,
  analyzeUrlIntelligence,
  calculateDeterministicScore,
  combineHybridScore,
  isPrivateOrReservedHost,
  type DetectionIndicator,
} from "../_shared/detectionEngine.ts";
import { callGeminiAnalysis } from "../_shared/geminiClient.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
const MAX_REDIRECTS = 5;
const FETCH_TIMEOUT_MS = 8000;
const MAX_BODY_BYTES = 512 * 1024;
const BLOCKED_CONTENT_TYPES = [
  "application/x-msdownload",
  "application/vnd.android.package-archive",
  "application/x-msi",
  "application/x-executable",
  "application/octet-stream",
];

type InspectorVerdict =
  | "SAFE SIGNALS DETECTED"
  | "LOW RISK"
  | "SUSPICIOUS"
  | "HIGH RISK"
  | "CRITICAL RISK"
  | "UNVERIFIED_INCOMPLETE"
  | "UNABLE TO INSPECT";

interface FindingDetail {
  what: string;
  why_it_matters: string;
  evidence: string;
  source: string;
  confidence: string;
  recommended_action: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
}

function getRegistrableDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  const twoPart = new Set(["co.in", "co.uk", "org.in", "gov.in", "net.in", "bank.in", "com.au", "co.jp"]);
  const lastTwo = parts.slice(-2).join(".");
  if (twoPart.has(lastTwo) && parts.length >= 3) return parts.slice(-3).join(".");
  return lastTwo;
}

function isPrivateIpv4Uint32(ip: number): boolean {
  const o1 = (ip >>> 24) & 0xff;
  const o2 = (ip >>> 16) & 0xff;
  if (o1 === 0) return true; // 0.0.0.0/8
  if (o1 === 10) return true; // 10.0.0.0/8
  if (o1 === 100 && o2 >= 64 && o2 <= 127) return true; // 100.64.0.0/10 CGNAT
  if (o1 === 127) return true; // 127.0.0.0/8
  if (o1 === 169 && o2 === 254) return true; // 169.254.0.0/16 Link-local & cloud metadata
  if (o1 === 172 && o2 >= 16 && o2 <= 31) return true; // 172.16.0.0/12
  if (o1 === 192 && o2 === 168) return true; // 192.168.0.0/16
  if (o1 >= 224) return true; // Multicast & reserved
  return false;
}

function parseNonstandardIpv4ToUint32(host: string): number | null {
  if (!/^[0-9a-fx.]+$/i.test(host)) return null;
  const parts = host.split(".");
  if (parts.length < 1 || parts.length > 4 || parts.some((p) => p.length === 0)) return null;
  const parsePart = (p: string): number | null => {
    if (/^0x[0-9a-f]+$/i.test(p)) return Number.parseInt(p.slice(2), 16);
    if (/^0[0-7]+$/.test(p)) return Number.parseInt(p, 8);
    if (/^\d+$/.test(p)) return Number.parseInt(p, 10);
    return null;
  };
  const nums = parts.map(parsePart);
  if (nums.some((n) => n === null || !Number.isFinite(n) || n < 0)) return null;
  const vals = nums as number[];
  if (vals.length === 1) return vals[0] <= 0xffffffff ? vals[0] >>> 0 : null;
  if (vals.length === 2) return vals[0] <= 0xff && vals[1] <= 0xffffff ? ((vals[0] << 24) | vals[1]) >>> 0 : null;
  if (vals.length === 3) return vals[0] <= 0xff && vals[1] <= 0xff && vals[2] <= 0xffff ? ((vals[0] << 24) | (vals[1] << 16) | vals[2]) >>> 0 : null;
  return vals.every((v) => v <= 0xff) ? ((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]) >>> 0 : null;
}

function isPrivateOrReservedTargetHost(rawHost: string): boolean {
  const clean = rawHost.toLowerCase().trim().replace(/^\[|\]$/g, "");
  if (!clean) return true;
  if (
    clean === "localhost" ||
    clean.endsWith(".localhost") ||
    clean === "metadata.google.internal" ||
    clean === "metadata" ||
    isPrivateOrReservedHost(clean)
  ) {
    return true;
  }
  const v4 = parseNonstandardIpv4ToUint32(clean);
  if (v4 !== null) return isPrivateIpv4Uint32(v4);

  // IPv6 & IPv4-mapped IPv6 checks
  if (clean.includes(":")) {
    if (clean === "::" || clean === "::1" || clean === "0:0:0:0:0:0:0:1" || clean === "0:0:0:0:0:0:0:0") return true;
    if (clean.startsWith("fc") || clean.startsWith("fd") || clean.startsWith("fe80") || clean.startsWith("ff")) return true;
    const v4MappedDotted = clean.match(/(?:::ffff:|0:0:0:0:0:ffff:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
    if (v4MappedDotted) {
      const mapped = parseNonstandardIpv4ToUint32(v4MappedDotted[1]);
      if (mapped !== null && isPrivateIpv4Uint32(mapped)) return true;
    }
    const v4MappedHex = clean.match(/(?:::ffff:|0:0:0:0:0:ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (v4MappedHex) {
      const hi = Number.parseInt(v4MappedHex[1], 16);
      const lo = Number.parseInt(v4MappedHex[2], 16);
      const mapped = ((hi << 16) | lo) >>> 0;
      if (isPrivateIpv4Uint32(mapped)) return true;
    }
  }
  return false;
}

async function resolveAndValidateDns(host: string): Promise<string[]> {
  if (parseNonstandardIpv4ToUint32(host) !== null || host.includes(":")) {
    return [host.replace(/^\[|\]$/g, "")];
  }
  const [aRecords, aaaaRecords] = await Promise.allSettled([
    Deno.resolveDns(host, "A"),
    Deno.resolveDns(host, "AAAA"),
  ]);
  const ips: string[] = [];
  if (aRecords.status === "fulfilled") ips.push(...aRecords.value);
  if (aaaaRecords.status === "fulfilled") ips.push(...aaaaRecords.value);
  for (const ip of ips) {
    if (isPrivateOrReservedTargetHost(ip)) {
      throw new Error(`Blocked DNS rebinding target: '${host}' resolved to private/reserved IP '${ip}'.`);
    }
  }
  return ips;
}

async function assertSafeTarget(rawUrl: string): Promise<{ url: URL; resolvedIps: string[] }> {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error("Invalid URL syntax.");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(`Unsupported protocol '${u.protocol}'. Only HTTP and HTTPS are permitted.`);
  }
  if (u.username || u.password) {
    throw new Error("Blocked URL containing embedded credentials.");
  }
  const host = u.hostname.toLowerCase();
  if (isPrivateOrReservedTargetHost(host)) {
    throw new Error(`Blocked SSRF target: private or reserved host '${host}'.`);
  }
  let resolvedIps: string[] = [];
  try {
    resolvedIps = await resolveAndValidateDns(host);
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("Blocked DNS")) throw err;
    throw new Error("DNS resolution failed for target host; inspection failed closed without exposing internal details.");
  }
  if (resolvedIps.length === 0) {
    throw new Error("DNS resolution returned no routable addresses; inspection failed closed.");
  }
  return { url: u, resolvedIps };
}

async function readBodyWithCapWithStatus(
  res: Response,
  maxBytes: number
): Promise<{ html: string; truncated: boolean; bytesRead: number }> {
  if (!res.body) return { html: "", truncated: false, bytesRead: 0 };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        const remaining = maxBytes - total;
        if (value.byteLength > remaining) {
          chunks.push(value.slice(0, remaining));
          total += remaining;
          truncated = true;
          await reader.cancel();
          break;
        }
        chunks.push(value);
        total += value.byteLength;
        if (total >= maxBytes) {
          const { done: nextDone, value: nextVal } = await reader.read();
          if (!nextDone && nextVal && nextVal.byteLength > 0) {
            truncated = true;
          }
          await reader.cancel();
          break;
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return {
    html: new TextDecoder("utf-8", { fatal: false }).decode(merged),
    truncated,
    bytesRead: total,
  };
}

async function readBodyWithCap(res: Response, maxBytes: number): Promise<string> {
  const result = await readBodyWithCapWithStatus(res, maxBytes);
  return result.html;
}

async function safeFetchWithRedirects(startUrl: string): Promise<{
  finalUrl: string;
  status: number;
  contentType: string;
  html: string;
  truncated: boolean;
  bytesRead: number;
  redirects: Array<{ from: string; to: string; status: number }>;
}> {
  let currentUrl = startUrl;
  const visitedUrls = new Set<string>();
  const redirects: Array<{ from: string; to: string; status: number }> = [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (visitedUrls.has(currentUrl)) {
      throw new Error("Blocked redirect loop detected.");
    }
    visitedUrls.add(currentUrl);

    const { url: safeUrl, resolvedIps } = await assertSafeTarget(currentUrl);
    if (/\.(?:exe|apk|msi|bat|scr|dmg|pkg)(?:\?|$)/i.test(safeUrl.pathname)) {
      throw new Error("Blocked potentially dangerous executable download URL.");
    }

    // For plain HTTP, pin validated destination IP directly so fetch cannot re-resolve DNS.
    let fetchUrl = safeUrl.toString();
    const headers: Record<string, string> = {
      "User-Agent": "ScamShield-Website-Inspector/1.0 (ReadOnly; +https://scamshield.local)",
      Accept: "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
    };
    if (safeUrl.protocol === "http:" && resolvedIps.length > 0) {
      const pinnedIp = resolvedIps[0].includes(":") ? `[${resolvedIps[0]}]` : resolvedIps[0];
      const pinned = new URL(safeUrl.toString());
      pinned.hostname = pinnedIp;
      fetchUrl = pinned.toString();
      headers["Host"] = safeUrl.host;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    let res: Response;
    try {
      res = await fetch(fetchUrl, {
        method: "GET",
        redirect: "manual",
        credentials: "omit",
        headers,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    // Post-connect DNS stability verification for HTTPS (prevents TTL=0 DNS rebinding)
    if (safeUrl.protocol === "https:") {
      try {
        await resolveAndValidateDns(safeUrl.hostname.toLowerCase());
      } catch (err) {
        await res.body?.cancel();
        throw err;
      }
    }

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      await res.body?.cancel();
      if (!loc) throw new Error("Redirect response missing Location header.");
      const nextUrl = new URL(loc, safeUrl).toString();
      await assertSafeTarget(nextUrl);
      redirects.push({ from: safeUrl.toString(), to: nextUrl, status: res.status });
      currentUrl = nextUrl;
      continue;
    }

    const contentType = (res.headers.get("content-type") || "").toLowerCase();
    if (BLOCKED_CONTENT_TYPES.some((b) => contentType.includes(b))) {
      await res.body?.cancel();
      throw new Error(`Blocked binary/executable content-type '${contentType}'.`);
    }

    const bodyResult = await readBodyWithCapWithStatus(res, MAX_BODY_BYTES);
    return {
      finalUrl: safeUrl.toString(),
      status: res.status,
      contentType,
      html: bodyResult.html,
      truncated: bodyResult.truncated,
      bytesRead: bodyResult.bytesRead,
      redirects,
    };
  }

  throw new Error(`Exceeded maximum redirect limit (${MAX_REDIRECTS}).`);
}

function parseUntrustedHtml(html: string, finalUrl: string) {
  const host = new URL(finalUrl).hostname.toLowerCase();
  const site = getRegistrableDomain(host);
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = (titleMatch?.[1] || "").replace(/\s+/g, " ").trim().slice(0, 200);

  const metaDescMatch =
    html.match(/<meta[^>]+(?:name|property)\s*=\s*["'](?:description|og:description)["'][^>]*content\s*=\s*["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content\s*=\s*["']([^"']+)["'][^>]*(?:name|property)\s*=\s*["'](?:description|og:description)["']/i);
  const metaDescription = (metaDescMatch?.[1] || "").replace(/\s+/g, " ").trim().slice(0, 300);

  const ogTitleMatch =
    html.match(/<meta[^>]+property\s*=\s*["']og:title["'][^>]*content\s*=\s*["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content\s*=\s*["']([^"']+)["'][^>]*property\s*=\s*["']og:title["']/i);
  const ogTitle = (ogTitleMatch?.[1] || "").replace(/\s+/g, " ").trim().slice(0, 200);

  const noscriptMatches = Array.from(html.matchAll(/<noscript[^>]*>([\s\S]*?)<\/noscript>/gi))
    .map((m) => m[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim())
    .filter(Boolean)
    .join(" ")
    .slice(0, 400);

  const stripped = html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 3500);

  const spaShellDetected =
    stripped.length < 40 &&
    (/id\s*=\s*["'](?:root|app|react-root|__next)["']/i.test(html) ||
      /data-reactroot|__NEXT_DATA__|ng-version/i.test(html) ||
      /<script[^>]+src=/i.test(html));

  const hasPasswordInput = /<input[^>]+type\s*=\s*["']?password["']?/i.test(html);
  const hasOtpInput = /\b(?:otp|one[-\s]?time\s+password|verification\s+code|2fa)\b/i.test(stripped);
  const hasCardInput = /\b(?:card\s+number|cvv|cvc|expiry\s+date|debit\s+card|credit\s+card)\b/i.test(stripped);

  const externalFormHosts: string[] = [];
  const formActions = html.matchAll(/<form[^>]+action\s*=\s*["']([^"']+)["']/gi);
  for (const m of formActions) {
    try {
      const actionUrl = new URL(m[1], finalUrl);
      if ((actionUrl.protocol === "http:" || actionUrl.protocol === "https:") && getRegistrableDomain(actionUrl.hostname) !== site) {
        externalFormHosts.push(actionUrl.hostname.toLowerCase());
      }
    } catch {
      // ignore malformed form action
    }
  }

  const upiMatches = Array.from(new Set(stripped.match(/\b[a-zA-Z0-9.\-_]{2,64}@(?:okhdfcbank|okaxis|oksbi|okicici|ybl|ibl|axl|paytm|sbi|upi)\b/gi) || []));

  const executableLinks: Array<{ url: string; extension: string; host: string; isExternal: boolean }> = [];
  const seenExecUrls = new Set<string>();
  const anchorTags = html.matchAll(/<a\b([^>]*)>/gi);
  for (const tag of anchorTags) {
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
      const normalizedLink = linkUrl.toString();
      if (seenExecUrls.has(normalizedLink)) continue;
      seenExecUrls.add(normalizedLink);
      const linkHost = linkUrl.hostname.toLowerCase();
      executableLinks.push({
        url: normalizedLink,
        extension: extMatch[1].toLowerCase(),
        host: linkHost,
        isExternal: getRegistrableDomain(linkHost) !== site,
      });
    } catch {
      // ignore malformed href
    }
  }

  const hasDownloadLink =
    executableLinks.length > 0 ||
    (/(?:device\s+(?:is\s+)?infected|critical\s+(?:security\s+)?update|trojan|virus|anydesk|teamviewer|quicksupport)/i.test(stripped) &&
      /\.(?:exe|apk|msi|bat|scr)\b/i.test(stripped));
  const hasPopupScript = /window\.open\s*\(|alert\s*\(/i.test(html);

  return {
    title: title || ogTitle,
    metaDescription,
    noscriptText: noscriptMatches,
    spaShellDetected,
    bodyText: stripped,
    hasPasswordInput,
    hasOtpInput,
    hasCardInput,
    externalFormHosts: Array.from(new Set(externalFormHosts)),
    upiIds: upiMatches,
    executableLinks,
    hasDownloadLink,
    hasPopupScript,
  };
}

export type InspectionCompletenessState = "complete" | "partial" | "incomplete" | "failed";

export interface InspectionCompletenessAssessment {
  state: InspectionCompletenessState;
  reason: string;
  challenge_detected: boolean;
  challenge_type: string | null;
  cross_domain_redirect: boolean;
  html_available: boolean;
  extracted_content_size: number;
  response_truncated: boolean;
  response_fetch_complete: boolean;
  static_html_analysis_complete: boolean;
  dynamic_content_inspected: boolean;
}

function assessInspectionCompleteness(params: {
  originalUrl: string;
  finalUrl: string;
  httpStatus: number;
  contentType: string;
  html: string;
  title: string;
  bodyText: string;
  redirects: Array<{ from: string; to: string; status: number }>;
  aiAvailable: boolean;
  fetchError?: string | null;
  bodyTruncated?: boolean;
}): InspectionCompletenessAssessment {
  const { originalUrl, finalUrl, httpStatus, html, title, bodyText, redirects, fetchError, bodyTruncated = false } = params;

  let crossDomainRedirect = false;
  try {
    const origDomain = getRegistrableDomain(new URL(originalUrl).hostname);
    for (const r of redirects) {
      const toDomain = getRegistrableDomain(new URL(r.to).hostname);
      if (toDomain !== origDomain) {
        crossDomainRedirect = true;
        break;
      }
    }
    if (!crossDomainRedirect && finalUrl) {
      const finalDomain = getRegistrableDomain(new URL(finalUrl).hostname);
      if (finalDomain !== origDomain) crossDomainRedirect = true;
    }
  } catch {
    // ignore URL parse issues
  }

  if (fetchError) {
    return {
      state: "failed",
      reason: fetchError,
      challenge_detected: false,
      challenge_type: null,
      cross_domain_redirect: crossDomainRedirect,
      html_available: false,
      extracted_content_size: 0,
      response_truncated: false,
      response_fetch_complete: false,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }

  const lowerTitle = (title || "").toLowerCase();
  const lowerBody = (bodyText || "").toLowerCase();
  const lowerHtml = (html || "").toLowerCase();
  const lowerFinal = (finalUrl || "").toLowerCase();

  // Detect challenge / anti-bot / interstitial pages
  let challengeType: string | null = null;
  if (lowerFinal.includes("google.com/sorry") || lowerBody.includes("unusual traffic from your computer network")) {
    challengeType = "google_sorry_challenge";
  } else if (
    lowerHtml.includes("cf-challenge") ||
    lowerHtml.includes("challenge-platform") ||
    lowerTitle.includes("just a moment") ||
    lowerBody.includes("verify you are human") ||
    lowerHtml.includes("g-recaptcha") ||
    lowerHtml.includes("h-captcha") ||
    lowerBody.includes("captcha")
  ) {
    challengeType = "captcha_or_bot_challenge";
  } else if (
    bodyText.length < 150 &&
    (/\bredirecting\b/i.test(lowerTitle) ||
      /http-equiv\s*=\s*["']?refresh["']?/i.test(lowerHtml) ||
      /\bplease wait\b|\bredirecting\b/i.test(lowerBody))
  ) {
    challengeType = "redirect_interstitial";
  }

  if (challengeType) {
    return {
      state: "incomplete",
      reason: `Destination served a challenge or redirect interstitial (${challengeType}); target page content could not be fully inspected.`,
      challenge_detected: true,
      challenge_type: challengeType,
      cross_domain_redirect: crossDomainRedirect,
      html_available: html.length > 0,
      extracted_content_size: bodyText.length,
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }

  if (httpStatus === 401 || httpStatus === 403 || httpStatus === 429 || httpStatus >= 500) {
    return {
      state: "incomplete",
      reason: `HTTP ${httpStatus} prevented full content retrieval (access restricted or rate-limited).`,
      challenge_detected: httpStatus === 403 || httpStatus === 429,
      challenge_type: httpStatus === 429 ? "rate_limited_429" : httpStatus === 403 ? "forbidden_403" : `http_${httpStatus}`,
      cross_domain_redirect: crossDomainRedirect,
      html_available: html.length > 0,
      extracted_content_size: bodyText.length,
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }

  if (bodyText.length < 40) {
    const isSpa =
      /id\s*=\s*["'](?:root|app|react-root|__next)["']/i.test(lowerHtml) ||
      /data-reactroot|__next_data__|ng-version/i.test(lowerHtml) ||
      /<script[^>]+src=/i.test(lowerHtml);
    return {
      state: "incomplete",
      reason: isSpa
        ? "Client-side JavaScript SPA shell detected (< 40 characters of server-rendered text). Static URL, TLS/redirect, domain-boundary, and meta-tag checks completed; client-rendered DOM cannot be executed server-side."
        : "HTTP response succeeded, but extracted readable text is insufficient (< 40 characters).",
      challenge_detected: false,
      challenge_type: null,
      cross_domain_redirect: crossDomainRedirect,
      html_available: html.length > 0,
      extracted_content_size: bodyText.length,
      response_truncated: Boolean(bodyTruncated),
      response_fetch_complete: !bodyTruncated,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }

  if (bodyTruncated) {
    return {
      state: "partial",
      reason: `HTTP response exceeded the ${Math.round(MAX_BODY_BYTES / 1024)} KB inspection cap and was truncated; HTML elements beyond the cap (such as forms or scripts) were not inspected, and dynamic browser-rendered content is not executed.`,
      challenge_detected: false,
      challenge_type: null,
      cross_domain_redirect: crossDomainRedirect,
      html_available: html.length > 0,
      extracted_content_size: bodyText.length,
      response_truncated: true,
      response_fetch_complete: false,
      static_html_analysis_complete: false,
      dynamic_content_inspected: false,
    };
  }

  if (bodyText.length < 200) {
    const hasSpaOrScriptLoader =
      /id\s*=\s*["'](?:root|app|react-root|__next)["']/i.test(lowerHtml) ||
      /data-reactroot|__next_data__|ng-version/i.test(lowerHtml) ||
      /<script[^>]+src=/i.test(lowerHtml);
    if (hasSpaOrScriptLoader) {
      return {
        state: "partial",
        reason:
          "HTTP response succeeded with limited readable content (< 200 characters) and external script-loader or SPA shell indicators; dynamic browser-rendered JS content was not inspected.",
        challenge_detected: false,
        challenge_type: null,
        cross_domain_redirect: crossDomainRedirect,
        html_available: html.length > 0,
        extracted_content_size: bodyText.length,
        response_truncated: false,
        response_fetch_complete: true,
        static_html_analysis_complete: false,
        dynamic_content_inspected: false,
      };
    }
    return {
      state: "complete",
      reason:
        "Static HTML response fully fetched and parsed (< 200 characters, no dynamic SPA/script-loader markers); dynamic browser-rendered JavaScript content was not inspected.",
      challenge_detected: false,
      challenge_type: null,
      cross_domain_redirect: crossDomainRedirect,
      html_available: html.length > 0,
      extracted_content_size: bodyText.length,
      response_truncated: false,
      response_fetch_complete: true,
      static_html_analysis_complete: true,
      dynamic_content_inspected: false,
    };
  }

  return {
    state: "complete",
    reason: "Static HTML response fully fetched and parsed; dynamic browser-rendered JavaScript content was not inspected.",
    challenge_detected: false,
    challenge_type: null,
    cross_domain_redirect: crossDomainRedirect,
    html_available: html.length > 0,
    extracted_content_size: bodyText.length,
    response_truncated: false,
    response_fetch_complete: true,
    static_html_analysis_complete: true,
    dynamic_content_inspected: false,
  };
}

function mapScoreToVerdict(score: number): InspectorVerdict {
  if (score >= 85) return "CRITICAL RISK";
  if (score >= 65) return "HIGH RISK";
  if (score >= 40) return "SUSPICIOUS";
  if (score >= 20) return "LOW RISK";
  return "SAFE SIGNALS DETECTED";
}

async function buildStableObservationId(userId: string, safeUrl: string): Promise<string> {
  const minuteBucket = new Date().toISOString().slice(0, 16); // YYYY-MM-DDTHH:MM idempotency window
  const data = new TextEncoder().encode(`${userId}::${safeUrl}::${minuteBucket}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
  return `obs_${hex.slice(0, 16)}`;
}

async function persistShadowObservationSafe(
  supabase: ReturnType<typeof createClient>,
  record: Record<string, unknown>
): Promise<void> {
  try {
    const { error: insertErr } = await supabase
      .from("shadow_observations")
      .upsert(record, { onConflict: "observation_id", ignoreDuplicates: true });
    if (insertErr) {
      console.error(
        JSON.stringify({
          event: "shadow_observation_insert_failed",
          observation_id: record.observation_id,
          code: insertErr.code || "UNKNOWN",
          message: String(insertErr.message || "Insert failed").slice(0, 200),
        })
      );
    }
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "shadow_observation_insert_exception",
        observation_id: record.observation_id,
        message: err instanceof Error ? err.message.slice(0, 200) : "Unknown error",
      })
    );
  }
}

serve(async (req) => {
  const cors = handleCors(req);
  if (cors) return cors;
  const responseCors = corsFor(req);

  try {
    const authHeader = req.headers.get("Authorization");
    if (!authHeader) {
      return new Response(JSON.stringify({ error: "Authentication required for website inspection." }), {
        status: 401,
        headers: { ...responseCors, "Content-Type": "application/json" },
      });
    }

    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);
    const token = authHeader.replace("Bearer ", "");
    const { data: { user } } = await supabase.auth.getUser(token);
    if (!user) {
      return new Response(JSON.stringify({ error: "Invalid or expired session token." }), {
        status: 401,
        headers: { ...responseCors, "Content-Type": "application/json" },
      });
    }

    const body = await req.json();
    const rawUrl = String(body?.url || "").trim();
    const allowAi = body?.allow_ai !== false;

    if (!rawUrl) {
      return new Response(JSON.stringify({ error: "Website URL cannot be empty." }), {
        status: 400,
        headers: { ...responseCors, "Content-Type": "application/json" },
      });
    }

    // Step 1–3: SSRF-safe validation + isolated fetch
    let fetched;
    try {
      fetched = await safeFetchWithRedirects(rawUrl);
    } catch (fetchErr) {
      const msg = fetchErr instanceof Error ? fetchErr.message : "Failed to load website safely.";
      try {
        const safeFailUrl = (() => {
          const u = new URL(rawUrl);
          return `${u.protocol}//${u.hostname.toLowerCase()}${u.pathname}`;
        })();
        const obsId = await buildStableObservationId(user.id, safeFailUrl);
        await persistShadowObservationSafe(supabase, {
          observation_id: obsId,
          inspection_id: `insp_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`,
          user_id: user.id,
          schema_version: "shadow-obs-v1.0.0",
          privacy_safe_url: safeFailUrl,
          registrable_domain: getRegistrableDomain(new URL(rawUrl).hostname),
          production_verdict: "UNABLE TO INSPECT",
          production_score: 0,
          deterministic_rule_ids: [],
          reputation_output: { status: "unavailable" },
          url_model_output: { status: "unavailable", reason: "inspection_failed" },
          website_v1_1_output: { status: "unavailable", reason: "inspection_failed" },
          website_v1_2_output: { status: "unavailable", reason: "inspection_failed" },
          disagreement_category: "inspection_failure",
          inspection_completeness: "failed",
          page_extraction_status: "failed",
          html_dom_extraction_status: "failed",
          redirect_count: 0,
          model_latency_ms: 0,
          evidence_provenance: {
            source: "inspect_website_edge",
            campaign_source: Deno.env.get("SHADOW_CAMPAIGN_SOURCE") || "authorized_inspection",
            environment: Deno.env.get("SHADOW_ENVIRONMENT") || "local",
            bridge_status: "skipped_failed_inspection",
            feature_contract_version: "shadow-feature-contract-v1",
            raw_html_stored: false,
            pii_redacted: true,
          },
          error_info: msg.slice(0, 300),
        });
      } catch {
        // Never alter UNABLE TO INSPECT response
      }
      return new Response(
        JSON.stringify({
          status: "unable_to_inspect",
          verdict: "UNABLE TO INSPECT" as InspectorVerdict,
          risk_score: null,
          confidence_level: "unavailable",
          url: rawUrl,
          error: msg,
          inspected_at: new Date().toISOString(),
          sections: {
            url_domain: [],
            website_content: [],
            login_forms: [],
            payment: [],
            behaviour: [],
            ai_analysis: [],
          },
        }),
        { status: 200, headers: { ...responseCors, "Content-Type": "application/json" } }
      );
    }

    // Step 4–6: Analyze URL, parsed HTML, forms, payments, threat intel & optional AI
    const urlIntel = analyzeUrlIntelligence(fetched.finalUrl);
    const parsed = parseUntrustedHtml(fetched.html, fetched.finalUrl);
    const textIntel = analyzeTextAndEmailIntelligence(`${parsed.title}\n${parsed.bodyText}`);

    const indicators: DetectionIndicator[] = [...urlIntel.indicators];
    const isHttps = fetched.finalUrl.startsWith("https://");
    const pageLower = `${parsed.title}\n${parsed.bodyText}`.toLowerCase();
    const hasHighRiskTextContext = textIntel.indicators.some(
      (i) =>
        i.indicator_type !== "CREDENTIAL_HARVESTING_OTP" &&
        (i.severity === "high" || i.severity === "critical")
    );
    const hasChatOrSupportOtpDemand =
      /(?:share|send|tell|reply\s+with)\b.{0,30}\b(?:otp|one[-\s]time\s+password|verification\s+code|login\s+pin)\b/i.test(pageLower) ||
      /(?:otp\s+share\s+karo|otp\s+batao|otp\s+bhejo)/i.test(pageLower);

    // Exclude benign keyword noise on websites; gate OTP prompts by contextual risk
    for (const ind of textIntel.indicators) {
      if (ind.indicator_type === "CREDENTIAL_HARVESTING_OTP") {
        const hasRiskyOtpContext =
          !isHttps ||
          parsed.externalFormHosts.length > 0 ||
          urlIntel.indicators.length > 0 ||
          hasHighRiskTextContext ||
          hasChatOrSupportOtpDemand;
        if (!hasRiskyOtpContext) {
          continue;
        }
      }
      if (ind.severity === "high" || ind.severity === "critical") {
        indicators.push(ind);
      }
    }

    if (parsed.externalFormHosts.length > 0 && (parsed.hasPasswordInput || parsed.hasCardInput || parsed.hasOtpInput)) {
      indicators.push({
        indicator_type: "EXTERNAL_CREDENTIAL_FORM",
        description: `Sensitive form submits to external host(s): ${parsed.externalFormHosts.join(", ")}`,
        severity: "critical",
        confidence: 0.95,
      });
    }

    // Contextual Remote-Access Tech Support Scam (requires tool + warning/helpline/coercion context)
    const hasRemoteAccessTool = /\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|screenconnect)\b/i.test(pageLower);
    const hasFakeSupportContext =
      /(?:defender\s+alert|system\s+(?:warning|infected)|zeus\s+trojan|virus\s+detected|toll[-\s]?free\s+helpline|call\s+helpline|certified\s+tech\s+support|remote\s+assistance|screen\s+shar(?:e|ing))/i.test(pageLower);
    if (hasRemoteAccessTool && hasFakeSupportContext) {
      indicators.push({
        indicator_type: "REMOTE_ACCESS_SUPPORT_SCAM",
        description: "Combines remote-access software with fake system warning or tech-support helpline coercion",
        severity: "high",
        confidence: 0.9,
      });
    }

    const finalDomain = finalHost ? getRegistrableDomain(finalHost) : "";
    const threatDomainsToCheck = Array.from(new Set([urlIntel.normalizedDomain, finalDomain].filter(Boolean)));
    const seenThreatDomains = new Set<string>();
    let threatIntelStatus: "checked_no_match" | "matched_threat" | "unavailable" | "not_checked" =
      threatDomainsToCheck.length > 0 ? "checked_no_match" : "not_checked";
    for (const td of threatDomainsToCheck) {
      if (seenThreatDomains.has(td)) continue;
      seenThreatDomains.add(td);
      try {
        const { data: threatData, error: threatErr } = await supabase
          .from("threat_intelligence")
          .select("*")
          .eq("indicator_value", td)
          .maybeSingle();
        if (threatErr) {
          threatIntelStatus = "unavailable";
          continue;
        }
        if (threatData) {
          threatIntelStatus = "matched_threat";
          const isRedirectDest = td !== urlIntel.normalizedDomain;
          indicators.unshift({
            indicator_type: "KNOWN_THREAT_INTEL",
            description: isRedirectDest
              ? `Redirect destination (${td}) matched verified threat intelligence (${threatData.source})`
              : `Initial target (${td}) matched verified threat intelligence (${threatData.source})`,
            severity: "critical",
            confidence: 1.0,
          });
        }
      } catch {
        threatIntelStatus = "unavailable";
      }
    }

    // Unified Executable Download Link evaluation (feeds both scoring indicators and sections.behaviour)
    let executableFinding: {
      what: string;
      why_it_matters: string;
      evidence: string;
      confidence: number;
      severity: "low" | "medium" | "high" | "critical";
      recommended_action: string;
    } | null = null;

    if (parsed.executableLinks.length > 0 || parsed.hasDownloadLink) {
      const hasSocialEngDownloadContext =
        /(?:device\s+(?:is\s+)?infected|critical\s+(?:security\s+)?update|trojan|virus|enable\s+unknown\s+sources|install\s+.*\bapk\b\s+immediately|fake\s+bank|kyc\s+update)/i.test(pageLower) ||
        hasRemoteAccessTool;
      const externalExecHosts = Array.from(
        new Set(parsed.executableLinks.filter((l) => l.isExternal).map((l) => l.host))
      );
      const sampleLinks =
        parsed.executableLinks.length > 0
          ? parsed.executableLinks.slice(0, 3).map((l) => l.url).join(" | ")
          : fetched.finalUrl;

      if (
        hasSocialEngDownloadContext ||
        !isHttps ||
        urlIntel.indicators.length > 0 ||
        threatIntelStatus === "matched_threat"
      ) {
        executableFinding = {
          what: "SUSPICIOUS_EXECUTABLE_DOWNLOAD",
          why_it_matters:
            "Executable/installer download link paired with social-engineering urgency, remote-access tool, insecure transport, or threat-intelligence/URL risk signals.",
          evidence: sampleLinks,
          severity: "high",
          confidence: 0.88,
          recommended_action: "Do not download or execute files from this page.",
        };
      } else if (externalExecHosts.length > 0) {
        executableFinding = {
          what: "EXTERNAL_EXECUTABLE_DOWNLOAD_LINK",
          why_it_matters: `HTML links to executable/installer file(s) hosted on external domain(s): ${externalExecHosts.join(", ")}.`,
          evidence: sampleLinks,
          severity: "medium",
          confidence: 0.78,
          recommended_action: "Verify the external host and publisher signature before downloading.",
        };
      } else {
        executableFinding = {
          what: "EXECUTABLE_DOWNLOAD_LINK",
          why_it_matters:
            "HTML contains direct link(s) to executable/installer files (.exe/.apk/.msi/.bat/.scr); verify publisher authenticity before running.",
          evidence: sampleLinks,
          severity: "medium",
          confidence: 0.7,
          recommended_action: "Confirm publisher identity and digital signature before downloading or running.",
        };
      }

      indicators.push({
        indicator_type: executableFinding.what,
        description: executableFinding.why_it_matters,
        severity: executableFinding.severity,
        confidence: executableFinding.confidence,
      });
    }

    const { score: ruleScore } = calculateDeterministicScore(indicators);
    const aiRes = allowAi ? await callGeminiAnalysis(`${fetched.finalUrl}\n${parsed.title}\n${parsed.bodyText.slice(0, 1200)}`, "url") : null;
    const hybrid = combineHybridScore(ruleScore, indicators, aiRes);
    const completeness = assessInspectionCompleteness({
      originalUrl: rawUrl,
      finalUrl: fetched.finalUrl,
      httpStatus: fetched.status,
      contentType: fetched.contentType,
      html: fetched.html,
      title: parsed.title,
      bodyText: parsed.bodyText,
      redirects: fetched.redirects,
      aiAvailable: Boolean(aiRes?.available),
      bodyTruncated: Boolean(fetched.truncated),
    });
    let verdict = mapScoreToVerdict(hybrid.finalScore);
    if ((completeness.state === "incomplete" || completeness.state === "failed") && hybrid.finalScore <= 20) {
      verdict = "UNVERIFIED_INCOMPLETE";
    }
    if (
      (completeness.response_truncated ||
        completeness.state === "partial" ||
        !completeness.static_html_analysis_complete ||
        threatIntelStatus === "unavailable" ||
        threatIntelStatus === "not_checked") &&
      hybrid.finalScore <= 20
    ) {
      verdict = "UNVERIFIED_INCOMPLETE";
    }

    // Shadow telemetry failure must never impact user inspection response — non-blocking, privacy-minimized shadow observation + bridge call (never affects verdict or score)
    try {
      const inspectionId = `insp_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
      const safeObsUrl = (() => {
        const u = new URL(fetched.finalUrl);
        const sensitiveKeys = new Set(["token", "access_token", "code", "state", "otp", "pin", "password", "session", "auth", "key", "secret"]);
        for (const [k] of u.searchParams.entries()) {
          if (sensitiveKeys.has(k.toLowerCase())) u.searchParams.set(k, "REDACTED");
        }
        return `${u.protocol}//${u.hostname.toLowerCase()}${u.pathname}${u.search}`;
      })();

      const shadowBridgeUrl = (Deno.env.get("SHADOW_BRIDGE_URL") || "").replace(/\/+$/, "");
      const shadowBridgeToken = Deno.env.get("SHADOW_BRIDGE_TOKEN") || "";
      let bridgeStatus = "unavailable";
      let urlOut: Record<string, unknown> = { status: "unavailable", reason: "bridge_not_configured" };
      let v11Out: Record<string, unknown> = { status: "unavailable", reason: "bridge_not_configured" };
      let v12Out: Record<string, unknown> = { status: "unavailable", reason: "bridge_not_configured" };
      let totalModelLatencyMs = 0;

      const isSafeBridgeScheme = (() => {
        if (!shadowBridgeUrl) return false;
        try {
          const bu = new URL(shadowBridgeUrl);
          const isLocal = bu.hostname === "127.0.0.1" || bu.hostname === "localhost";
          return bu.protocol === "https:" || (isLocal && bu.protocol === "http:");
        } catch {
          return false;
        }
      })();

      if (shadowBridgeUrl && !isSafeBridgeScheme) {
        bridgeStatus = "bridge_insecure_url";
      } else if (shadowBridgeUrl && shadowBridgeToken) {
        const bridgeCtrl = new AbortController();
        const bridgeTimer = setTimeout(() => bridgeCtrl.abort(), 1500);
        try {
          const bridgeRes = await fetch(`${shadowBridgeUrl}/v1/shadow/website`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${shadowBridgeToken}`,
            },
            body: JSON.stringify({
              inspection_id: inspectionId,
              url: safeObsUrl,
              title: parsed.title.slice(0, 300),
              body_text: parsed.bodyText.slice(0, 3500),
              has_password_input: parsed.hasPasswordInput,
              has_otp_input: parsed.hasOtpInput,
              has_card_input: parsed.hasCardInput,
              external_form_action: parsed.externalFormHosts.length > 0,
              redirect_count: fetched.redirects.length,
              has_suspicious_download: parsed.hasDownloadLink,
              has_upi_id: parsed.upiIds.length > 0,
              is_https: isHttps,
              include_url_model: true,
              model_versions: ["website-content-model-v1.1.0", "website-content-model-v1.2.0"],
            }),
            signal: bridgeCtrl.signal,
          });
          if (bridgeRes.ok) {
            const bridgeJson = await bridgeRes.json();
            if (bridgeJson && bridgeJson.feature_contract_version === "shadow-feature-contract-v1" && bridgeJson.predictions) {
              const preds = bridgeJson.predictions as Record<string, { model_version?: string; latency_ms?: number }>;
              const expectedVersions = ["url-model-v1.0.0", "website-content-model-v1.1.0", "website-content-model-v1.2.0"];
              const hasMismatch = expectedVersions.some((v) => preds[v]?.model_version && preds[v].model_version !== v);
              bridgeStatus = hasMismatch ? "model_version_mismatch" : String(bridgeJson.bridge_status || "ok");
              urlOut = preds["url-model-v1.0.0"] || { status: "unavailable" };
              v11Out = preds["website-content-model-v1.1.0"] || { status: "unavailable" };
              v12Out = preds["website-content-model-v1.2.0"] || { status: "unavailable" };
              totalModelLatencyMs =
                Number((urlOut as { latency_ms?: number }).latency_ms || 0) +
                Number((v11Out as { latency_ms?: number }).latency_ms || 0) +
                Number((v12Out as { latency_ms?: number }).latency_ms || 0);
            } else {
              bridgeStatus = "invalid_response";
            }
          } else if (bridgeRes.status === 401 || bridgeRes.status === 403) {
            bridgeStatus = "auth_failure";
          } else {
            bridgeStatus = `http_${bridgeRes.status}`;
          }
        } catch (bridgeErr) {
          const isTimeout = bridgeErr instanceof Error && bridgeErr.name === "AbortError";
          bridgeStatus = isTimeout ? "timeout" : "unavailable";
          const reason = isTimeout ? "bridge_timeout" : "bridge_unreachable";
          urlOut = { status: "unavailable", reason };
          v11Out = { status: "unavailable", reason };
          v12Out = { status: "unavailable", reason };
        } finally {
          clearTimeout(bridgeTimer);
        }
      }

      const anyExecuted = [urlOut, v11Out, v12Out].some((o) => o.status === "executed");
      const anyThreat = [urlOut, v11Out, v12Out].some((o) => o.status === "executed" && o.predicted_label !== "legitimate");
      const allThreat = anyExecuted && [urlOut, v11Out, v12Out].filter((o) => o.status === "executed").every((o) => o.predicted_label !== "legitimate");
      const prodThreat = hybrid.finalScore >= 40;
      const disagreementCat = !anyExecuted
        ? "missing_evidence"
        : !prodThreat && anyThreat
          ? allThreat ? "requires_manual_review" : "potential_false_positive"
          : prodThreat && !anyThreat
            ? "potential_false_negative"
            : "agreement";

      const stableObsId = await buildStableObservationId(user.id, safeObsUrl);
      await persistShadowObservationSafe(supabase, {
        observation_id: stableObsId,
        inspection_id: inspectionId,
        user_id: user.id,
        schema_version: "shadow-obs-v1.0.0",
        privacy_safe_url: safeObsUrl,
        registrable_domain: getRegistrableDomain(new URL(fetched.finalUrl).hostname),
        production_verdict: verdict,
        production_score: hybrid.finalScore,
        deterministic_rule_ids: indicators.map((i) => i.indicator_type),
        reputation_output: { status: urlIntel.isOfficial ? "official_domain" : "unknown" },
        url_model_output: urlOut,
        website_v1_1_output: v11Out,
        website_v1_2_output: v12Out,
        disagreement_category: disagreementCat,
        inspection_completeness: completeness.state === "incomplete" ? "partial" : completeness.state,
        page_extraction_status: completeness.challenge_detected ? "challenge_blocked" : "ok",
        html_dom_extraction_status: parsed.bodyText.length > 0 ? "ok" : "url_only",
        redirect_count: fetched.redirects.length,
        model_latency_ms: totalModelLatencyMs,
        evidence_provenance: {
          source: "inspect_website_edge",
          campaign_source: Deno.env.get("SHADOW_CAMPAIGN_SOURCE") || "authorized_inspection",
          environment: Deno.env.get("SHADOW_ENVIRONMENT") || "local",
          bridge_status: bridgeStatus,
          detailed_completeness: completeness.state,
          challenge_type: completeness.challenge_type,
          feature_contract_version: "shadow-feature-contract-v1",
          raw_html_stored: false,
          pii_redacted: true,
        },
      });
    } catch (shadowErr) {
      console.error(
        JSON.stringify({
          event: "shadow_pipeline_error",
          message: shadowErr instanceof Error ? shadowErr.message.slice(0, 200) : "Unknown shadow error",
        })
      );
    }

    const sections: Record<string, FindingDetail[]> = {
      url_domain: urlIntel.indicators.map((i) => ({
        what: i.indicator_type,
        why_it_matters: i.description,
        evidence: urlIntel.normalizedDomain,
        source: "url_intelligence",
        confidence: `${Math.round(i.confidence * 100)}%`,
        recommended_action: "Verify the exact registrable domain before proceeding.",
        severity: i.severity,
      })),
      website_content: textIntel.indicators.map((i) => ({
        what: i.indicator_type,
        why_it_matters: i.description,
        evidence: parsed.title || fetched.finalUrl,
        source: "content_rules",
        confidence: `${Math.round(i.confidence * 100)}%`,
        recommended_action: "Treat urgent or unsolicited reward/KYC claims with caution.",
        severity: i.severity,
      })),
      login_forms: parsed.hasPasswordInput || parsed.hasOtpInput || parsed.hasCardInput
        ? [{
            what: parsed.externalFormHosts.length > 0 ? "EXTERNAL_CREDENTIAL_FORM" : "CREDENTIAL_OR_PAYMENT_INPUTS_PRESENT",
            why_it_matters: parsed.externalFormHosts.length > 0
              ? `Form posts sensitive fields to external host(s): ${parsed.externalFormHosts.join(", ")}`
              : "Page contains password, OTP, or card input fields on the same domain.",
            evidence: `password=${parsed.hasPasswordInput}, otp=${parsed.hasOtpInput}, card=${parsed.hasCardInput}`,
            source: "dom_form_inspector",
            confidence: parsed.externalFormHosts.length > 0 ? "95%" : "75%",
            recommended_action: parsed.externalFormHosts.length > 0
              ? "Do not submit credentials or card details."
              : "Confirm the domain is authentic before entering credentials.",
            severity: parsed.externalFormHosts.length > 0 ? "critical" : "info",
          }]
        : [],
      payment: parsed.upiIds.map((vpa) => ({
        what: "EMBEDDED_UPI_IDENTIFIER",
        why_it_matters: "UPI handle extracted from page; recipient identity is not verified without authorized PSP lookup.",
        evidence: vpa,
        source: "payment_extractor",
        confidence: "80%",
        recommended_action: "Verify recipient identity independently before sending funds.",
        severity: "info",
      })),
      behaviour: [
        ...(fetched.redirects.length > 0
          ? [{
              what: "HTTP_REDIRECT_CHAIN",
              why_it_matters: `Inspected URL redirected ${fetched.redirects.length} time(s).`,
              evidence: fetched.redirects.map((r) => `${r.status} -> ${r.to}`).join(" | "),
              source: "isolated_http_fetcher",
              confidence: "100%",
              recommended_action: "Confirm final destination domain matches your intended site.",
              severity: fetched.redirects.length >= 3 ? ("medium" as const) : ("info" as const),
            }]
          : []),
        ...(executableFinding
          ? [{
              what: executableFinding.what,
              why_it_matters: executableFinding.why_it_matters,
              evidence: executableFinding.evidence,
              source: "html_inspector",
              confidence: `${Math.round(executableFinding.confidence * 100)}%`,
              recommended_action: executableFinding.recommended_action,
              severity: executableFinding.severity,
            }]
          : []),
      ],
      ai_analysis: aiRes?.available
        ? [{
            what: "GEMINI_HYBRID_ANALYSIS",
            why_it_matters: aiRes.summary || "AI-assisted contextual assessment.",
            evidence: (aiRes.threat_types || []).join(", ") || "No AI threat types flagged",
            source: "gemini_ai",
            confidence: `${Math.round((aiRes.confidence || 0.75) * 100)}%`,
            recommended_action: "AI signals supplement deterministic rules and never override confirmed threats.",
            severity: hybrid.finalScore >= 70 ? "high" : "info",
          }]
        : [{
            what: "AI_UNAVAILABLE_FALLBACK",
            why_it_matters: "AI analysis unavailable; evaluated using deterministic rules and isolated page inspection.",
            evidence: "rules_only",
            source: "hybrid_engine",
            confidence: hybrid.detection_confidence !== null ? `${Math.round(hybrid.detection_confidence * 100)}% (heuristic)` : "Unavailable (fallback not shown)",
            recommended_action: "Review deterministic findings above.",
            severity: "info",
          }],
    };

    const detectionConfidencePct =
      hybrid.detection_confidence !== null ? Math.round(hybrid.detection_confidence * 100) : null;

    return new Response(
      JSON.stringify({
        status: "completed",
        verdict,
        risk_score: hybrid.finalScore,
        detection_confidence: detectionConfidencePct,
        model_probability: null,
        confidence_calibration_status: hybrid.confidence_calibration_status,
        confidence_level:
          hybrid.detection_confidence === null
            ? "unavailable"
            : hybrid.detection_confidence >= 0.8
              ? "high"
              : hybrid.detection_confidence >= 0.55
                ? "medium"
                : "low",
        confidence_score: detectionConfidencePct,
        inspection_completeness: completeness.state,
        completeness_reason: completeness.reason,
        response_truncated: completeness.response_truncated,
        response_fetch_complete: completeness.response_fetch_complete,
        static_html_analysis_complete: completeness.static_html_analysis_complete,
        dynamic_content_inspected: completeness.dynamic_content_inspected,
        threat_intel_status: threatIntelStatus,
        challenge_detected: completeness.challenge_detected,
        challenge_type: completeness.challenge_type,
        cross_domain_redirect: completeness.cross_domain_redirect,
        verification_status: "unverified",
        ground_truth_status: "unreviewed",
        inspected_at: new Date().toISOString(),
        url: rawUrl,
        final_url: fetched.finalUrl,
        website_name: parsed.title || urlIntel.normalizedDomain,
        domain_info: {
          domain: urlIntel.normalizedDomain,
          is_official_brand: urlIntel.isOfficial,
          http_status: fetched.status,
          is_https: fetched.finalUrl.startsWith("https://"),
        },
        redirects: fetched.redirects,
        sections,
        note:
          verdict === "UNVERIFIED_INCOMPLETE"
            ? "Inspection incomplete; insufficient evidence is not proof of maliciousness or safety."
            : "SAFE SIGNALS DETECTED does not guarantee a website is harmless.",
      }),
      { status: 200, headers: { ...responseCors, "Content-Type": "application/json" } }
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Inspection failed";
    return new Response(
      JSON.stringify({
        status: "unable_to_inspect",
        verdict: "UNABLE TO INSPECT" as InspectorVerdict,
        risk_score: null,
        confidence_level: "unavailable",
        error: msg,
        inspected_at: new Date().toISOString(),
      }),
      { status: 200, headers: { ...responseCors, "Content-Type": "application/json" } }
    );
  }
});
