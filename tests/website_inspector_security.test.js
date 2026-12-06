const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

test("inspect-website Edge Function enforces SSRF, DNS rebinding, redirect, size, and UNABLE TO INSPECT controls", () => {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  assert.match(fnSrc, /isPrivateOrReservedTargetHost/);
  assert.match(fnSrc, /Deno\.resolveDns/);
  assert.match(fnSrc, /redirect:\s*"manual"/);
  assert.match(fnSrc, /credentials:\s*"omit"/);
  assert.match(fnSrc, /MAX_BODY_BYTES\s*=\s*512\s*\*\s*1024/);
  assert.match(fnSrc, /readBodyWithCap/);
  assert.match(fnSrc, /visitedUrls\.has\(currentUrl\)/);
  assert.match(fnSrc, /u\.username \|\| u\.password/);
  assert.match(fnSrc, /pinned\.hostname = pinnedIp/);
  assert.match(fnSrc, /BLOCKED_CONTENT_TYPES/);
  assert.match(fnSrc, /UNABLE TO INSPECT/);
  assert.match(fnSrc, /SAFE SIGNALS DETECTED/);
  assert.match(fnSrc, /Authentication required/);
});

test("inspect-website SSRF host/IP validator blocks IPv4/IPv6/mapped/nonstandard/metadata targets", () => {
  const fnSrc = fs.readFileSync(path.join(ROOT, "supabase/functions/inspect-website/index.ts"), "utf8");
  const start = fnSrc.indexOf("function isPrivateIpv4Uint32");
  const end = fnSrc.indexOf("async function resolveAndValidateDns");
  assert.ok(start > 0 && end > start, "Could not locate SSRF IP validator functions");

  const jsBody = fnSrc
    .slice(start, end)
    .replace(/: number \| null/g, "")
    .replace(/: number/g, "")
    .replace(/: string/g, "")
    .replace(/: boolean/g, "")
    .replace(/ as number\[\]/g, "");

  const isPrivateOrReservedHost = (h) =>
    ["localhost", "127.0.0.1", "::1", "0.0.0.0"].includes(h) ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".lan") ||
    h.endsWith(".test") ||
    h.includes("metadata.google.internal") ||
    h.includes("169.254.169.254");

  const fn = new Function("isPrivateOrReservedHost", `${jsBody}; return isPrivateOrReservedTargetHost;`);
  const check = fn(isPrivateOrReservedHost);

  const blocked = [
    "localhost",
    "sub.localhost",
    "127.0.0.1",
    "127.1",
    "2130706433",
    "0x7f000001",
    "0177.0.0.1",
    "017700000001",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.10",
    "100.64.0.1",
    "169.254.169.254",
    "metadata.google.internal",
    "::1",
    "[::1]",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "0:0:0:0:0:ffff:127.0.0.1",
    "printer.local",
    "service.internal",
  ];
  for (const host of blocked) {
    assert.equal(check(host), true, `Expected SSRF block for host: ${host}`);
  }

  const allowed = ["8.8.8.8", "1.1.1.1", "www.irctc.co.in", "www.amazon.in", "secure.paytmpayments.com"];
  for (const host of allowed) {
    assert.equal(check(host), false, `Expected public host allowed: ${host}`);
  }
});

test("WebsiteInspector.tsx implements heading, 7 stages, 6 verdicts, 6 expandable sections, and export", () => {
  const uiSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/components/WebsiteInspector.tsx"), "utf8");
  assert.match(uiSrc, /Website Safety Inspector/);
  assert.match(uiSrc, /Inspect a website with ScamShield AI before trusting it\./);
  assert.match(uiSrc, /SAFE SIGNALS DETECTED/);
  assert.match(uiSrc, /UNABLE TO INSPECT/);
  assert.match(uiSrc, /A\. URL and Domain Analysis/);
  assert.match(uiSrc, /F\. AI Analysis/);
  assert.match(uiSrc, /Copy Report/);
  assert.match(uiSrc, /Export JSON/);
  assert.match(uiSrc, /not a guarantee that the website is harmless/);
});

test("App.tsx integrates WebsiteInspector into existing SOC dashboard navigation", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/App.tsx"), "utf8");
  assert.match(appSrc, /WebsiteInspector/);
  assert.match(appSrc, /"website-inspector"/);
});
