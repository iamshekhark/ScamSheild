# Phase 10.5B — CORS Remediation Report

## Scope & Constraints
- **Local changes and tests only.** No deployment, no hosted secret/config changes, no migrations.
- **Files Changed:**
  - `supabase/functions/inspect-website/index.ts`
  - `tests/phase10_5b_cors_remediation.test.js` (new regression test suite)

## Inspection Findings
1. `supabase/functions/_shared/cors.ts` exports:
   - `isAllowedOrigin(origin)`: allows `ALLOWED_ORIGINS` env entries (defaulting to `http://localhost:5173,http://localhost:5174,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:5174,http://127.0.0.1:3000`), `chrome-extension://*`, and `http(s)://localhost` / `127.0.0.1`.
   - `corsFor(req)`: returns `Vary: Origin`, `Access-Control-Allow-Headers`, `Access-Control-Allow-Methods`, and sets `Access-Control-Allow-Origin: origin` **only** when `isAllowedOrigin(origin)` is true (never `*` and never reflecting disallowed origins).
   - `handleCors(req)`: returns `403` on `OPTIONS` from disallowed origins and `204` with `corsFor(req)` for allowed origins.
2. `supabase/functions/inspect-website/index.ts` previously imported `corsHeaders` (`Access-Control-Allow-Origin: *`) and used `{ ...corsHeaders, "Content-Type": "application/json" }` on all 6 JSON `Response` paths (auth errors `401`, validation error `400`, `UNABLE TO INSPECT`, success `200`, and catch exception).
3. Note on other Edge Functions: `extension-sync/index.ts` already uses `corsFor(req)`; other legacy functions in `supabase/functions/*/index.ts` still reference `corsHeaders` and were left untouched to keep scope strictly within `inspect-website` as requested.

## Remediation Applied (`supabase/functions/inspect-website/index.ts`)
- Replaced `corsHeaders` import with `corsFor`.
- Computed `const responseCors = corsFor(req);` once per request after `handleCors(req)`.
- Replaced all 6 `{ ...corsHeaders, "Content-Type": "application/json" }` response headers with `{ ...responseCors, "Content-Type": "application/json" }`:
  1. Missing `Authorization` header (`401`)
  2. Invalid/expired session token (`401`)
  3. Empty URL validation error (`400`)
  4. `safeFetchWithRedirects` failure (`UNABLE TO INSPECT`)
  5. Successful inspection (`200`)
  6. Top-level `catch` exception (`UNABLE TO INSPECT`)

## CORS vs. Authentication & Server-to-Server Calls
- **CORS** is a browser-enforced cross-origin read policy (`Origin` header + `Access-Control-Allow-Origin`). Non-browser server-to-server requests (no `Origin` header) are not blocked by `handleCors(req)`.
- **Authentication** (`verify_jwt: true` at the Supabase gateway + `supabase.auth.getUser(token)` inside `inspect-website/index.ts`) remains strictly enforced on every request regardless of `Origin`.

## Production `ALLOWED_ORIGINS` Requirement
No production web dashboard origin is configured in `.env.example`, `dashboard/.env*`, or `supabase/config.toml`. Before hosting the dashboard on a non-localhost production domain, `ALLOWED_ORIGINS` must be configured in Supabase Edge Function secrets for `twrdubnndhgbqlaeeabl` (alongside deploying the updated `inspect-website`).
