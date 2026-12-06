# Phase 10.4 — CORS Audit Report

## Inspected Implementation
- `supabase/functions/_shared/cors.ts` (lines 1–60)
- `supabase/functions/inspect-website/index.ts` (lines 561–583, 1025–1070)
- Hosted secrets list (`npx supabase secrets list --project-ref twrdubnndhgbqlaeeabl`)

## Exact Allowed-Origin Policy (`_shared/cors.ts`)
1. `ALLOWED` reads `Deno.env.get("ALLOWED_ORIGINS")`, defaulting when unset to:
   `http://localhost:5173,http://localhost:5174,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:5174,http://127.0.0.1:3000`
2. `isAllowedOrigin(origin)` returns `true` only if:
   - `ALLOWED.includes(origin)`, OR
   - `origin.startsWith("chrome-extension://")`, OR
   - `origin` parses as `http:`/`https:` with `hostname === "localhost"` or `hostname === "127.0.0.1"`.
3. `handleCors(req)` on `OPTIONS`:
   - If `origin && !isAllowedOrigin(origin)`: returns `403` (`"Origin not allowed by CORS policy"`).
   - Otherwise: returns `204` with `corsFor(req)` headers (`Vary: Origin`, `Access-Control-Allow-Origin: <origin>`).

## Live Preflight Verification
- `OPTIONS` with `Origin: http://localhost:5173` → **204 No Content**, `Access-Control-Allow-Origin: http://localhost:5173` (allowed because `http://localhost:5173` is in the default `ALLOWED` list and matches `localhost`).
- `OPTIONS` with `Origin: https://evil.example` → **403 Forbidden** (arbitrary origins are **not** reflected on preflight).

## Findings & Configuration Observations
1. **Why `http://localhost:5173` is allowed:** It is in the default `ALLOWED_ORIGINS` fallback in `_shared/cors.ts` and matches the `localhost` check in `isAllowedOrigin`.
2. **Production `ALLOWED_ORIGINS` secret not configured:** `ALLOWED_ORIGINS` is not present in `supabase secrets list` for `twrdubnndhgbqlaeeabl`. If the dashboard is hosted on a non-localhost production origin, `OPTIONS` preflight will return `403` until `ALLOWED_ORIGINS` is configured.
3. **`POST` responses use `corsHeaders` (`*`) instead of `corsFor(req)`:** While `OPTIONS` preflight uses `handleCors(req)` + `corsFor(req)` (strict origin allowlist), `inspect-website/index.ts` attaches `...corsHeaders` (`"Access-Control-Allow-Origin": "*"`) on `POST` JSON responses. `Access-Control-Allow-Credentials` is not set, so cookies are not sent cross-origin, and `Authorization` + `apikey` + `content-type` + `x-client-info` + `x-extension-device-token` are explicitly listed in `Access-Control-Allow-Headers`. Using `corsFor(req)` consistently on `POST` responses is cleaner if strict origin parity is desired.
