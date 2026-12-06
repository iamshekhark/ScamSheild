# Phase 7.4: OAuth & External Identity Provider Validation

## Implemented Controls
- Added `VERIFIED_OAUTH_PROVIDERS` and `classifyOAuthRedirect(targetUrl)` in both `extension/rules.js` and `supabase/functions/_shared/detectionEngine.ts` covering:
  - **LinkedIn** (`linkedin.com`, `/oauth/`, `/uas/login`)
  - **Google** (`accounts.google.com`, `/o/oauth2/`, `/signin/oauth`)
  - **Apple** (`appleid.apple.com`, `/auth/authorize`)
  - **Microsoft** (`login.microsoftonline.com`, `login.live.com`, `/oauth2/`, `/authorize`)
  - **GitHub** (`github.com`, `/login/oauth/`)
- `classifyOAuthRedirect` requires **both** a verified provider hostname hierarchy (`host === d || host.endsWith("." + d)`), a valid OAuth endpoint path, and standard OAuth query parameters (`client_id`, `redirect_uri`, or `response_type`).
- Unverified external OAuth-like URLs (e.g., `https://evil-oauth.xyz/oauth/v2/authorization?response_type=code&client_id=abc`) return `isVerifiedOAuth: false`.
