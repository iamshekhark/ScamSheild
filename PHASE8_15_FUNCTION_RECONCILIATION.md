# ScamShield Phase 8.15 — Edge Function Reconciliation (`twrdubnndhgbqlaeeabl`)

**Command:** `npx supabase functions list --project-ref twrdubnndhgbqlaeeabl` (Read-Only)  
**Totals:** **23 local functions / 23 hosted `ACTIVE` functions** (`0` missing locally, `0` missing remotely).

| Function Slug | Hosted Status | Hosted Version | `verify_jwt` | Notes |
|---|---|---|---|---|
| `extension-sync` | `ACTIVE` | `v1` | `false` | Deployed (handles JWT & `x-extension-device-token` internally) |
| `inspect-website` | `ACTIVE` | `v15` | `true` | Deployed |
| `generate-insights` | `ACTIVE` | `v28` | `false` | Deployed (validates JWT via `supabase.auth.getUser`) |
| `verify-payment-verification` | `ACTIVE` | `v15` | `true` | Deployed (returns `PROVIDER_NOT_CONFIGURED` until PayU secrets set) |
| `request-email-verification` | `ACTIVE` | `v24` | `false` | Deployed (updated in Phase 8.13) |
| `verify-email-code` | `ACTIVE` | `v21` | `false` | Deployed |
| `scan-email` | `ACTIVE` | `v20` | `false` | Deployed |
| `analyze-scam` | `ACTIVE` | `v20` | `false` | Deployed |
| `sync-email-account` | `ACTIVE` | `v22` | `false` | Deployed |
| `complete-email-oauth` | `ACTIVE` | `v21` | `false` | Deployed |
| `disconnect-email-account` | `ACTIVE` | `v20` | `false` | Deployed |
| `start-email-oauth` | `ACTIVE` | `v20` | `false` | Deployed |
| `resend-email-verification` | `ACTIVE` | `v20` | `false` | Deployed |
| `verify-payment-risk` | `ACTIVE` | `v24` (verify) | `false` | Deployed |
| Remaining 9 functions (`threat-check`, `get-scan-history`, `get-payment-scan-history`, `check-payment-reputation`, `send-weekly-security-summary`, `update-notification-preferences`, `submit-feedback`, `delete-account-data`, etc.) | `ACTIVE` | `v18–v19` | `false` | All 23 local slugs present and `ACTIVE` remotely |

*Note:* Remote bundles report eszip hashes (`ezbr_sha256`), not raw source SHA-256; if any local file was edited after the function's `updated_at`, a targeted re-deploy ensures exact parity.
