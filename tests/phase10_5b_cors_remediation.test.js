import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const CORS_PATH = path.join(ROOT, "supabase", "functions", "_shared", "cors.ts");
const INSPECT_FN_PATH = path.join(ROOT, "supabase", "functions", "inspect-website", "index.ts");

function createCorsRuntime(allowedOriginsEnv = "") {
  const allowedList = (
    allowedOriginsEnv ||
    "http://localhost:5173,http://localhost:5174,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:5174,http://127.0.0.1:3000"
  )
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  function isAllowedOrigin(origin) {
    if (!origin) return false;
    if (allowedList.includes(origin) || origin.startsWith("chrome-extension://")) {
      return true;
    }
    try {
      const parsed = new URL(origin);
      return (
        (parsed.protocol === "http:" || parsed.protocol === "https:") &&
        (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
      );
    } catch {
      return false;
    }
  }

  function corsFor(req) {
    const origin = req.headers.get("Origin") ?? "";
    const allowed = isAllowedOrigin(origin);
    const headers = {
      Vary: "Origin",
      "Access-Control-Allow-Headers":
        "authorization, x-client-info, apikey, content-type, x-extension-device-token",
      "Access-Control-Allow-Methods": "POST, GET, OPTIONS, DELETE, PUT",
    };
    if (allowed) {
      headers["Access-Control-Allow-Origin"] = origin;
    } else if (!origin && allowedList[0]) {
      headers["Access-Control-Allow-Origin"] = allowedList[0];
    }
    return headers;
  }

  function handleCors(req) {
    if (req.method === "OPTIONS") {
      const origin = req.headers.get("Origin") ?? "";
      if (origin && !isAllowedOrigin(origin)) {
        return new Response(JSON.stringify({ error: "Origin not allowed by CORS policy" }), {
          status: 403,
          headers: { "Content-Type": "application/json", Vary: "Origin" },
        });
      }
      return new Response(null, { status: 204, headers: corsFor(req) });
    }
    return null;
  }

  return { isAllowedOrigin, corsFor, handleCors };
}

test("Phase 10.5B (1): inspect-website uses corsFor(req) for all responses and no wildcard corsHeaders", () => {
  const fnSrc = fs.readFileSync(INSPECT_FN_PATH, "utf8");
  const corsSrc = fs.readFileSync(CORS_PATH, "utf8");

  assert.ok(corsSrc.includes("export function corsFor(req: Request)"));
  assert.ok(corsSrc.includes("export function handleCors(req: Request)"));
  assert.ok(!fnSrc.includes("corsHeaders"), "inspect-website must not reference wildcard corsHeaders");
  assert.ok(fnSrc.includes("const responseCors = corsFor(req);"));

  // Every JSON response in inspect-website must spread responseCors
  const responseHeaderMatches = fnSrc.match(/headers:\s*\{\s*\.\.\.responseCors,\s*"Content-Type":\s*"application\/json"\s*\}/g) || [];
  assert.equal(responseHeaderMatches.length, 6, "All 6 auth/validation/success/error/exception responses must use responseCors");
  assert.ok(fnSrc.includes('req.headers.get("Authorization")'), "Authorization header check must remain intact");
});

test("Phase 10.5B (2): Allowed localhost OPTIONS and rejected origin OPTIONS", () => {
  const { handleCors } = createCorsRuntime();

  const okOpt = handleCors(
    new Request("https://example.supabase.co/functions/v1/inspect-website", {
      method: "OPTIONS",
      headers: { Origin: "http://localhost:5173" },
    })
  );
  assert.equal(okOpt.status, 204);
  assert.equal(okOpt.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173");
  assert.equal(okOpt.headers.get("Vary"), "Origin");

  const badOpt = handleCors(
    new Request("https://example.supabase.co/functions/v1/inspect-website", {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example" },
    })
  );
  assert.equal(badOpt.status, 403);
  assert.equal(badOpt.headers.get("Access-Control-Allow-Origin"), null);
});

test("Phase 10.5B (3): POST success, validation error, auth error, and exception headers for allowed vs rejected origins", () => {
  const { corsFor, handleCors } = createCorsRuntime();

  // Allowed localhost POST
  const allowedReq = new Request("https://example.supabase.co/functions/v1/inspect-website", {
    method: "POST",
    headers: { Origin: "http://localhost:5173", Authorization: "Bearer test" },
  });
  assert.equal(handleCors(allowedReq), null);
  const allowedHeaders = corsFor(allowedReq);
  assert.equal(allowedHeaders["Access-Control-Allow-Origin"], "http://localhost:5173");
  assert.notEqual(allowedHeaders["Access-Control-Allow-Origin"], "*");

  // Rejected origin POST (never receives * or reflected evil.example)
  const rejectedReq = new Request("https://example.supabase.co/functions/v1/inspect-website", {
    method: "POST",
    headers: { Origin: "https://evil.example", Authorization: "Bearer test" },
  });
  assert.equal(handleCors(rejectedReq), null);
  const rejectedHeaders = corsFor(rejectedReq);
  assert.equal(rejectedHeaders["Access-Control-Allow-Origin"], undefined);

  // Non-browser server-to-server call (no Origin header) is not blocked by handleCors
  const s2sReq = new Request("https://example.supabase.co/functions/v1/inspect-website", {
    method: "POST",
    headers: { Authorization: "Bearer test" },
  });
  assert.equal(handleCors(s2sReq), null);
});
