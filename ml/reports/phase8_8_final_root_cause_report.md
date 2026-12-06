# Phase 8.8 — Final Root Cause Report

## Summary of Confirmed Root Causes
1. **Edge Function Connectivity (`Failed to send a request to the Edge Function`)**:
   - Live OPTIONS probe against `twrdubnndhgbqlaeeabl.supabase.co/functions/v1/*` confirmed `extension-sync` returned **HTTP 404** (created locally in Phase 8.5, not yet deployed remotely).
   - `supabase/functions/_shared/cors.ts` rejected non-listed localhost/preview ports (e.g. `:4173`) with HTTP 403 on OPTIONS preflight.
   - Frontend callers lacked unified error classification (`invokeEdgeFunction`) and consistent Retry actions.
2. **OAuth Setup & Docs**:
   - `EmailConnections.tsx` linked to `docs/OAUTH_SETUP_GUIDE.md` via a broken `alert(...)` link and mixed backend/frontend redirect URIs without clearly separating public IDs vs server-side Supabase secrets.
3. **Obsolete Extension Settings & Try Samples**:
   - `extension/popup.html` and `popup.js` exposed backend URL/key/engine configuration fields to normal users and included synthetic `Try a sample...` chips alongside `EmailProtection.tsx` `Quick Samples`.
4. **Verified-Only & Confidence Policy**:
   - `WebsiteInspector.tsx` displayed `"Unavailable (Fallback)"`, `"Unavailable (No ML executed)"`, and `"UNVERIFIED · UNREVIEWED"`; `popup.js` displayed `"Confidence: Unavailable"` and `"Verified · <LEVEL>"` for rule-only scans.
5. **SPA Website Inspection**:
   - `inspect-website/index.ts` stripped `<script>`/`<style>`/`<meta>` tags, leaving `< 40` characters for JS-rendered SPA shells (e.g. Instagram signup) without extracting `<meta name="description">`, `og:title`, `<noscript>`, or identifying SPA shells explicitly.
