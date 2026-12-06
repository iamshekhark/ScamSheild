// CORS configuration for Supabase Edge Functions
const ALLOWED = (
  Deno.env.get("ALLOWED_ORIGINS") ??
  "http://localhost:5173,http://localhost:5174,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:5174,http://127.0.0.1:3000"
)
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

export function isAllowedOrigin(origin: string): boolean {
  if (!origin) return false;
  if (ALLOWED.includes(origin) || origin.startsWith("chrome-extension://")) {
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

export function corsFor(req: Request) {
  const origin = req.headers.get("Origin") ?? "";
  const allowed = isAllowedOrigin(origin);
  const headers: Record<string, string> = {
    "Vary": "Origin",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-extension-device-token",
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS, DELETE, PUT",
  };
  if (allowed) {
    headers["Access-Control-Allow-Origin"] = origin;
  } else if (!origin && ALLOWED[0]) {
    headers["Access-Control-Allow-Origin"] = ALLOWED[0];
  }
  return headers;
}

export const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-extension-device-token",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS, DELETE, PUT",
};

export function handleCors(req: Request): Response | null {
  if (req.method === "OPTIONS") {
    const origin = req.headers.get("Origin") ?? "";
    if (origin && !isAllowedOrigin(origin)) {
      return new Response(JSON.stringify({ error: "Origin not allowed by CORS policy" }), {
        status: 403,
        headers: { "Content-Type": "application/json", "Vary": "Origin" }
      });
    }
    return new Response(null, { status: 204, headers: corsFor(req) });
  }
  return null;
}
