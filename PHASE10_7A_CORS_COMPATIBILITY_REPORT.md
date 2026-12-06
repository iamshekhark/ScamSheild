# Phase 10.7A — Hosted CORS Compatibility Report

## Shared Policy (`supabase/functions/_shared/cors.ts`)
- `ALLOWED` defaults (when `ALLOWED_ORIGINS` is unset) to:
  `http://localhost:5173,http://localhost:5174,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:5174,http://127.0.0.1:3000`
- `isAllowedOrigin("http://localhost:5173")` returns `true` both via `ALLOWED.includes(origin)` and via `parsed.protocol === "http:" && parsed.hostname === "localhost"`.

## Policy Checks for `http://localhost:5173`
- **`OPTIONS` Preflight:** `handleCors(req)` returns `204 No Content` with `Access-Control-Allow-Origin: http://localhost:5173` and `Vary: Origin` (live preflight against `twrdubnndhgbqlaeeabl` already confirmed `204` with `Access-Control-Allow-Origin: http://localhost:5173`).
- **`POST` Response Policy:** `corsFor(req)` returns `Access-Control-Allow-Origin: http://localhost:5173` and `Vary: Origin` across all 6 JSON response paths (`401`, `400`, `UNABLE TO INSPECT`, `200`, `catch`).
- **`Authorization` & `Content-Type` Headers:** Explicitly allowed in `Access-Control-Allow-Headers`: `authorization, x-client-info, apikey, content-type, x-extension-device-token`.
- **Rejected Arbitrary Origins:** `https://evil.example` receives `403` on `OPTIONS` and receives **no** `Access-Control-Allow-Origin` header on `POST` (never `*`, never reflected).
- **Secrets Requirement:** No `ALLOWED_ORIGINS` secret update is required while the dashboard is hosted locally at `http://localhost:5173`.
